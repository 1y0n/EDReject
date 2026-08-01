/*
 * divert_reject.cpp — WinDivert 双句柄按进程丢包（SOCKET 映射 + NETWORK 丢包）
 *
 * 用法（需管理员）:
 *   divert_reject.exe --pid  1234
 *   divert_reject.exe --pid  100,200 --name chrome.exe,msedge.exe
 *   divert_reject.exe --path "C:\\Path\\a.exe,C:\\Path\\b.exe"
 *   divert_reject.exe --name chrome.exe
 *
 * 依赖（与 exe 同目录）:
 *   WinDivert.dll + WinDivert64.sys（官方预编译 x64）
 *
 * 说明:
 *   - --pid/--path/--name 可混用（并集）；逗号分隔多值；无效项警告并跳过
 *
 * 编译见 build_divert_reject.bat
 */

#define WIN32_LEAN_AND_MEAN
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <tlhelp32.h>

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>

#include <atomic>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "windivert.h"

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")

namespace {

constexpr DWORD kPidRefreshMs = 500;
constexpr DWORD kTableSeedMs = 1000;
constexpr INT16 kSocketPriority = 1000;
constexpr INT16 kNetworkPriority = 0;
constexpr UINT kPacketBufSize = WINDIVERT_MTU_MAX;

HANDLE g_exitEvent = nullptr;
HANDLE g_socketHandle = INVALID_HANDLE_VALUE;
HANDLE g_networkHandle = INVALID_HANDLE_VALUE;

std::mutex g_mu;
std::set<DWORD> g_targetPids;

// 精确五元组 -> PID（CONNECT/ACCEPT/表种子）
struct FlowKey {
    UINT8 protocol = 0;
    UINT16 localPort = 0;
    UINT16 remotePort = 0;
    UINT32 localAddr[4] = {};
    UINT32 remoteAddr[4] = {};

    bool operator<(const FlowKey& o) const {
        if (protocol != o.protocol) return protocol < o.protocol;
        if (localPort != o.localPort) return localPort < o.localPort;
        if (remotePort != o.remotePort) return remotePort < o.remotePort;
        const int lc = memcmp(localAddr, o.localAddr, sizeof(localAddr));
        if (lc != 0) return lc < 0;
        return memcmp(remoteAddr, o.remoteAddr, sizeof(remoteAddr)) < 0;
    }
};

// 本机端口归属（LISTEN / 本地侧），覆盖入站到监听端口的场景
struct LocalKey {
    UINT8 protocol = 0;
    UINT16 localPort = 0;

    bool operator<(const LocalKey& o) const {
        if (protocol != o.protocol) return protocol < o.protocol;
        return localPort < o.localPort;
    }
};

std::map<FlowKey, DWORD> g_flows;
std::map<LocalKey, DWORD> g_locals;

std::atomic<UINT64> g_dropped{0};
std::atomic<UINT64> g_passed{0};
std::atomic<bool> g_running{true};

struct Targets {
    std::vector<DWORD> pids;
    std::vector<std::wstring> paths;
    std::vector<std::wstring> names;
};

void ConWrite(HANDLE handle, const wchar_t* text) {
    if (!text || !handle || handle == INVALID_HANDLE_VALUE) {
        return;
    }
    const DWORD len = static_cast<DWORD>(wcslen(text));
    if (len == 0) {
        return;
    }
    if (GetFileType(handle) == FILE_TYPE_CHAR) {
        DWORD written = 0;
        WriteConsoleW(handle, text, len, &written, nullptr);
        return;
    }
    DWORD written = 0;
    WriteFile(handle, text, len * sizeof(wchar_t), &written, nullptr);
}

void ConPrint(bool toErr, const wchar_t* fmt, ...) {
    wchar_t buf[4096];
    va_list args;
    va_start(args, fmt);
    _vsnwprintf_s(buf, _TRUNCATE, fmt, args);
    va_end(args);
    ConWrite(GetStdHandle(toErr ? STD_ERROR_HANDLE : STD_OUTPUT_HANDLE), buf);
}

bool IsElevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }
    TOKEN_ELEVATION elev = {};
    DWORD len = 0;
    const BOOL ok = GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &len);
    CloseHandle(token);
    return ok && elev.TokenIsElevated;
}

std::wstring NormalizePath(const std::wstring& path) {
    wchar_t full[MAX_PATH * 4] = {};
    const DWORD n = GetFullPathNameW(path.c_str(), ARRAYSIZE(full), full, nullptr);
    if (n == 0 || n >= ARRAYSIZE(full)) {
        return path;
    }
    return full;
}

bool PathFromPid(DWORD pid, std::wstring* outPath, bool quiet) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) {
        if (!quiet) {
            ConPrint(true, L"[错误] 无法打开 PID %lu (Win32=%lu)\n", pid, GetLastError());
        }
        return false;
    }
    wchar_t buf[MAX_PATH * 4] = {};
    DWORD size = ARRAYSIZE(buf);
    const BOOL ok = QueryFullProcessImageNameW(process, 0, buf, &size);
    CloseHandle(process);
    if (!ok) {
        if (!quiet) {
            ConPrint(true, L"[错误] 查询 PID %lu 路径失败 (Win32=%lu)\n", pid, GetLastError());
        }
        return false;
    }
    *outPath = NormalizePath(buf);
    return true;
}

BOOL WINAPI ConsoleCtrlHandler(DWORD ctrlType) {
    switch (ctrlType) {
    case CTRL_C_EVENT:
    case CTRL_BREAK_EVENT:
    case CTRL_CLOSE_EVENT:
    case CTRL_LOGOFF_EVENT:
    case CTRL_SHUTDOWN_EVENT:
        g_running = false;
        if (g_exitEvent) {
            SetEvent(g_exitEvent);
        }
        if (g_socketHandle != INVALID_HANDLE_VALUE) {
            WinDivertShutdown(g_socketHandle, WINDIVERT_SHUTDOWN_BOTH);
        }
        if (g_networkHandle != INVALID_HANDLE_VALUE) {
            WinDivertShutdown(g_networkHandle, WINDIVERT_SHUTDOWN_BOTH);
        }
        return TRUE;
    default:
        return FALSE;
    }
}

bool FileExists(const std::wstring& path) {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY);
}

std::wstring TrimWs(const std::wstring& s) {
    size_t b = 0;
    while (b < s.size() && (s[b] == L' ' || s[b] == L'\t')) {
        ++b;
    }
    size_t e = s.size();
    while (e > b && (s[e - 1] == L' ' || s[e - 1] == L'\t')) {
        --e;
    }
    return s.substr(b, e - b);
}

void SplitCsv(const std::wstring& raw, std::vector<std::wstring>* out) {
    out->clear();
    size_t start = 0;
    while (start <= raw.size()) {
        const size_t comma = raw.find(L',', start);
        const std::wstring part =
            TrimWs(comma == std::wstring::npos ? raw.substr(start) : raw.substr(start, comma - start));
        if (!part.empty()) {
            out->push_back(part);
        }
        if (comma == std::wstring::npos) {
            break;
        }
        start = comma + 1;
    }
}

bool ParsePidToken(const std::wstring& token, DWORD* outPid) {
    wchar_t* end = nullptr;
    const unsigned long v = wcstoul(token.c_str(), &end, 10);
    if (end == token.c_str() || *end != L'\0' || v == 0) {
        return false;
    }
    *outPid = static_cast<DWORD>(v);
    return true;
}

bool CollectTargetPids(const Targets& targets, std::set<DWORD>* pids) {
    pids->clear();
    for (DWORD pid : targets.pids) {
        pids->insert(pid);
    }

    if (targets.names.empty() && targets.paths.empty()) {
        return true;
    }

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        ConPrint(true, L"[错误] CreateToolhelp32Snapshot 失败 (Win32=%lu)\n", GetLastError());
        return false;
    }

    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            for (const auto& name : targets.names) {
                if (_wcsicmp(pe.szExeFile, name.c_str()) == 0) {
                    pids->insert(pe.th32ProcessID);
                    break;
                }
            }
            if (!targets.paths.empty()) {
                std::wstring path;
                if (!PathFromPid(pe.th32ProcessID, &path, true)) {
                    continue;
                }
                for (const auto& want : targets.paths) {
                    if (_wcsicmp(path.c_str(), want.c_str()) == 0) {
                        pids->insert(pe.th32ProcessID);
                        break;
                    }
                }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return true;
}

void Ipv4ToMapped(UINT32 ipv4NetOrder, UINT32 out[4]) {
    out[0] = 0;
    out[1] = 0;
    out[2] = htonl(0x0000ffff);
    out[3] = ipv4NetOrder;
}

void ZeroAddr(UINT32 out[4]) {
    out[0] = out[1] = out[2] = out[3] = 0;
}

void UpsertFlowLocked(const FlowKey& key, DWORD pid) {
    g_flows[key] = pid;
    LocalKey lk{};
    lk.protocol = key.protocol;
    lk.localPort = key.localPort;
    if (lk.localPort != 0) {
        g_locals[lk] = pid;
    }
}

void EraseFlowLocked(const FlowKey& key) {
    g_flows.erase(key);
}

void UpsertLocalLocked(UINT8 protocol, UINT16 localPort, DWORD pid) {
    if (localPort == 0) {
        return;
    }
    LocalKey lk{};
    lk.protocol = protocol;
    lk.localPort = localPort;
    g_locals[lk] = pid;
}

void ApplySocketEvent(const WINDIVERT_ADDRESS& addr) {
    const WINDIVERT_DATA_SOCKET& s = addr.Socket;
    FlowKey key{};
    key.protocol = s.Protocol;
    key.localPort = s.LocalPort;
    key.remotePort = s.RemotePort;
    memcpy(key.localAddr, s.LocalAddr, sizeof(key.localAddr));
    memcpy(key.remoteAddr, s.RemoteAddr, sizeof(key.remoteAddr));

    std::lock_guard<std::mutex> lock(g_mu);

    switch (addr.Event) {
    case WINDIVERT_EVENT_SOCKET_BIND:
    case WINDIVERT_EVENT_SOCKET_LISTEN:
        UpsertLocalLocked(s.Protocol, s.LocalPort, s.ProcessId);
        // BIND/LISTEN 远端常为 0，仍记一条便于精确匹配
        UpsertFlowLocked(key, s.ProcessId);
        break;
    case WINDIVERT_EVENT_SOCKET_CONNECT:
    case WINDIVERT_EVENT_SOCKET_ACCEPT:
        UpsertFlowLocked(key, s.ProcessId);
        break;
    case WINDIVERT_EVENT_SOCKET_CLOSE:
        EraseFlowLocked(key);
        // 不立刻删 localOwners：同端口可能仍有其他连接；靠表种子修正
        break;
    default:
        break;
    }
}

bool LookupOwner(UINT8 protocol,
                 const UINT32 localAddr[4],
                 UINT16 localPort,
                 const UINT32 remoteAddr[4],
                 UINT16 remotePort,
                 DWORD* outPid) {
    FlowKey key{};
    key.protocol = protocol;
    key.localPort = localPort;
    key.remotePort = remotePort;
    memcpy(key.localAddr, localAddr, sizeof(key.localAddr));
    memcpy(key.remoteAddr, remoteAddr, sizeof(key.remoteAddr));

    std::lock_guard<std::mutex> lock(g_mu);
    auto it = g_flows.find(key);
    if (it != g_flows.end()) {
        *outPid = it->second;
        return true;
    }

    // LISTEN：远端未知时的回退
    FlowKey wild = key;
    ZeroAddr(wild.remoteAddr);
    wild.remotePort = 0;
    it = g_flows.find(wild);
    if (it != g_flows.end()) {
        *outPid = it->second;
        return true;
    }

    LocalKey lk{};
    lk.protocol = protocol;
    lk.localPort = localPort;
    auto lit = g_locals.find(lk);
    if (lit != g_locals.end()) {
        *outPid = lit->second;
        return true;
    }
    return false;
}

bool IsTargetPid(DWORD pid) {
    std::lock_guard<std::mutex> lock(g_mu);
    return g_targetPids.find(pid) != g_targetPids.end();
}

void SeedFromTcpTable4() {
    ULONG size = 0;
    DWORD err = GetTcpTable2(nullptr, &size, FALSE);
    if (err != ERROR_INSUFFICIENT_BUFFER) {
        return;
    }
    std::vector<BYTE> buf(size);
    auto* table = reinterpret_cast<PMIB_TCPTABLE2>(buf.data());
    err = GetTcpTable2(table, &size, FALSE);
    if (err != NO_ERROR) {
        return;
    }

    std::lock_guard<std::mutex> lock(g_mu);
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const MIB_TCPROW2& row = table->table[i];
        FlowKey key{};
        key.protocol = IPPROTO_TCP;
        key.localPort = ntohs(static_cast<UINT16>(row.dwLocalPort));
        key.remotePort = ntohs(static_cast<UINT16>(row.dwRemotePort));
        Ipv4ToMapped(row.dwLocalAddr, key.localAddr);
        if (row.dwState == MIB_TCP_STATE_LISTEN) {
            ZeroAddr(key.remoteAddr);
            key.remotePort = 0;
        } else {
            Ipv4ToMapped(row.dwRemoteAddr, key.remoteAddr);
        }
        UpsertFlowLocked(key, row.dwOwningPid);
    }
}

void SeedFromTcpTable6() {
    ULONG size = 0;
    DWORD err = GetTcp6Table2(nullptr, &size, FALSE);
    if (err != ERROR_INSUFFICIENT_BUFFER) {
        return;
    }
    std::vector<BYTE> buf(size);
    auto* table = reinterpret_cast<PMIB_TCP6TABLE2>(buf.data());
    err = GetTcp6Table2(table, &size, FALSE);
    if (err != NO_ERROR) {
        return;
    }

    std::lock_guard<std::mutex> lock(g_mu);
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const MIB_TCP6ROW2& row = table->table[i];
        FlowKey key{};
        key.protocol = IPPROTO_TCP;
        key.localPort = ntohs(static_cast<UINT16>(row.dwLocalPort));
        key.remotePort = ntohs(static_cast<UINT16>(row.dwRemotePort));
        memcpy(key.localAddr, &row.LocalAddr, sizeof(key.localAddr));
        if (row.State == MIB_TCP_STATE_LISTEN) {
            ZeroAddr(key.remoteAddr);
            key.remotePort = 0;
        } else {
            memcpy(key.remoteAddr, &row.RemoteAddr, sizeof(key.remoteAddr));
        }
        UpsertFlowLocked(key, row.dwOwningPid);
    }
}

void SeedFromUdpTable(ULONG family) {
    DWORD size = 0;
    DWORD err = GetExtendedUdpTable(nullptr, &size, FALSE, family, UDP_TABLE_OWNER_PID, 0);
    if (err != ERROR_INSUFFICIENT_BUFFER) {
        return;
    }
    std::vector<BYTE> buf(size);
    err = GetExtendedUdpTable(buf.data(), &size, FALSE, family, UDP_TABLE_OWNER_PID, 0);
    if (err != NO_ERROR) {
        return;
    }

    std::lock_guard<std::mutex> lock(g_mu);
    if (family == AF_INET) {
        auto* table = reinterpret_cast<PMIB_UDPTABLE_OWNER_PID>(buf.data());
        for (DWORD i = 0; i < table->dwNumEntries; ++i) {
            const MIB_UDPROW_OWNER_PID& row = table->table[i];
            const UINT16 port = ntohs(static_cast<UINT16>(row.dwLocalPort));
            UpsertLocalLocked(IPPROTO_UDP, port, row.dwOwningPid);
            FlowKey key{};
            key.protocol = IPPROTO_UDP;
            key.localPort = port;
            key.remotePort = 0;
            Ipv4ToMapped(row.dwLocalAddr, key.localAddr);
            ZeroAddr(key.remoteAddr);
            UpsertFlowLocked(key, row.dwOwningPid);
        }
    } else if (family == AF_INET6) {
        auto* table = reinterpret_cast<PMIB_UDP6TABLE_OWNER_PID>(buf.data());
        for (DWORD i = 0; i < table->dwNumEntries; ++i) {
            const MIB_UDP6ROW_OWNER_PID& row = table->table[i];
            const UINT16 port = ntohs(static_cast<UINT16>(row.dwLocalPort));
            UpsertLocalLocked(IPPROTO_UDP, port, row.dwOwningPid);
            FlowKey key{};
            key.protocol = IPPROTO_UDP;
            key.localPort = port;
            key.remotePort = 0;
            memcpy(key.localAddr, &row.ucLocalAddr, sizeof(key.localAddr));
            ZeroAddr(key.remoteAddr);
            UpsertFlowLocked(key, row.dwOwningPid);
        }
    }
}

void SeedEndpointTables() {
    SeedFromTcpTable4();
    SeedFromTcpTable6();
    SeedFromUdpTable(AF_INET);
    SeedFromUdpTable(AF_INET6);
}

bool PacketToTuple(const UINT8* packet,
                   UINT packetLen,
                   const WINDIVERT_ADDRESS& addr,
                   UINT8* protocol,
                   UINT32 localAddr[4],
                   UINT16* localPort,
                   UINT32 remoteAddr[4],
                   UINT16* remotePort) {
    PWINDIVERT_IPHDR ipHdr = nullptr;
    PWINDIVERT_IPV6HDR ipv6Hdr = nullptr;
    UINT8 proto = 0;
    PWINDIVERT_TCPHDR tcpHdr = nullptr;
    PWINDIVERT_UDPHDR udpHdr = nullptr;

    if (!WinDivertHelperParsePacket(packet, packetLen, &ipHdr, &ipv6Hdr, &proto, nullptr,
                                    nullptr, &tcpHdr, &udpHdr, nullptr, nullptr, nullptr,
                                    nullptr)) {
        return false;
    }

    *protocol = proto;
    UINT16 srcPort = 0;
    UINT16 dstPort = 0;
    if (tcpHdr) {
        srcPort = ntohs(tcpHdr->SrcPort);
        dstPort = ntohs(tcpHdr->DstPort);
    } else if (udpHdr) {
        srcPort = ntohs(udpHdr->SrcPort);
        dstPort = ntohs(udpHdr->DstPort);
    } else {
        // ICMP 等：无端口时用 localOwners 匹配不到则放行
        srcPort = 0;
        dstPort = 0;
    }

    UINT32 srcAddr[4] = {};
    UINT32 dstAddr[4] = {};
    if (ipHdr) {
        Ipv4ToMapped(ipHdr->SrcAddr, srcAddr);
        Ipv4ToMapped(ipHdr->DstAddr, dstAddr);
    } else if (ipv6Hdr) {
        memcpy(srcAddr, ipv6Hdr->SrcAddr, sizeof(srcAddr));
        memcpy(dstAddr, ipv6Hdr->DstAddr, sizeof(dstAddr));
    } else {
        return false;
    }

    if (addr.Outbound) {
        memcpy(localAddr, srcAddr, sizeof(srcAddr));
        memcpy(remoteAddr, dstAddr, sizeof(dstAddr));
        *localPort = srcPort;
        *remotePort = dstPort;
    } else {
        memcpy(localAddr, dstAddr, sizeof(dstAddr));
        memcpy(remoteAddr, srcAddr, sizeof(srcAddr));
        *localPort = dstPort;
        *remotePort = srcPort;
    }
    return true;
}

void SocketThreadMain() {
    WINDIVERT_ADDRESS addr{};
    while (g_running) {
        if (!WinDivertRecv(g_socketHandle, nullptr, 0, nullptr, &addr)) {
            const DWORD err = GetLastError();
            if (!g_running || err == ERROR_NO_DATA || err == ERROR_OPERATION_ABORTED) {
                break;
            }
            continue;
        }
        ApplySocketEvent(addr);
    }
}

void NetworkThreadMain() {
    std::vector<UINT8> packet(kPacketBufSize);
    WINDIVERT_ADDRESS addr{};

    while (g_running) {
        UINT recvLen = 0;
        if (!WinDivertRecv(g_networkHandle, packet.data(), kPacketBufSize, &recvLen, &addr)) {
            const DWORD err = GetLastError();
            if (!g_running || err == ERROR_NO_DATA || err == ERROR_OPERATION_ABORTED) {
                break;
            }
            continue;
        }

        bool drop = false;
        UINT8 protocol = 0;
        UINT32 localAddr[4] = {};
        UINT32 remoteAddr[4] = {};
        UINT16 localPort = 0;
        UINT16 remotePort = 0;

        if (PacketToTuple(packet.data(), recvLen, addr, &protocol, localAddr, &localPort,
                          remoteAddr, &remotePort)) {
            DWORD owner = 0;
            if (LookupOwner(protocol, localAddr, localPort, remoteAddr, remotePort, &owner) &&
                IsTargetPid(owner)) {
                drop = true;
            }
        }

        if (drop) {
            ++g_dropped;
            continue;  // 不 reinject = 丢包
        }

        if (!WinDivertSend(g_networkHandle, packet.data(), recvLen, nullptr, &addr)) {
            // 注入失败时包已离开队列，忽略常见竞态
        } else {
            ++g_passed;
        }
    }
}

void PrintUsage(const wchar_t* exe) {
    ConPrint(false, L"用法 (需管理员权限):\n");
    ConPrint(false, L"  %s --pid  <PID>[,PID...]\n", exe);
    ConPrint(false, L"  %s --path <可执行文件完整路径>[,路径...]\n", exe);
    ConPrint(false, L"  %s --name <进程名.exe>[,名称...]\n", exe);
    ConPrint(false, L"  可混用多种开关；逗号分隔多值\n");
    ConPrint(false, L"\n");
    ConPrint(false, L"说明:\n");
    ConPrint(false, L"  - SOCKET 层建立五元组→PID 映射，NETWORK 层丢弃目标进程包\n");
    ConPrint(false, L"  - 覆盖 IPv4/IPv6、TCP/UDP；含已有连接；Ctrl+C 退出即恢复\n");
    ConPrint(false, L"  - 需同目录 WinDivert.dll + WinDivert64.sys（官方预编译）\n");
}

bool ParseArgs(int argc, wchar_t** argv, Targets* targets) {
    if (argc < 3) {
        return false;
    }

    bool sawAny = false;
    for (int i = 1; i < argc; ++i) {
        const std::wstring flag = argv[i];
        if (i + 1 >= argc) {
            return false;
        }
        const std::wstring value = argv[++i];
        std::vector<std::wstring> parts;
        SplitCsv(value, &parts);
        if (parts.empty()) {
            ConPrint(true, L"[错误] %s 值为空\n", flag.c_str());
            return false;
        }

        if (flag == L"--pid") {
            for (const auto& p : parts) {
                DWORD pid = 0;
                if (!ParsePidToken(p, &pid)) {
                    ConPrint(true, L"[警告] 无效 PID，已跳过: %s\n", p.c_str());
                    continue;
                }
                targets->pids.push_back(pid);
            }
            sawAny = true;
        } else if (flag == L"--path") {
            for (const auto& p : parts) {
                targets->paths.push_back(p);
            }
            sawAny = true;
        } else if (flag == L"--name") {
            for (const auto& p : parts) {
                targets->names.push_back(p);
            }
            sawAny = true;
        } else {
            return false;
        }
    }
    return sawAny;
}

bool FinalizeTargets(Targets* targets) {
    std::vector<std::wstring> okPaths;
    for (const auto& raw : targets->paths) {
        const std::wstring full = NormalizePath(raw);
        if (!FileExists(full)) {
            ConPrint(true, L"[警告] 路径不存在或不是文件，已跳过: %s\n", full.c_str());
            continue;
        }
        okPaths.push_back(full);
    }
    targets->paths.swap(okPaths);

    if (targets->pids.empty() && targets->paths.empty() && targets->names.empty()) {
        ConPrint(true, L"[错误] 没有有效目标\n");
        return false;
    }
    return true;
}

void PrintTargets(const Targets& targets) {
    for (DWORD pid : targets.pids) {
        std::wstring path;
        if (PathFromPid(pid, &path, true)) {
            ConPrint(false, L"[目标] PID %lu -> %s\n", pid, path.c_str());
        } else {
            ConPrint(true, L"[警告] 无法打开 PID %lu，仍纳入目标集合\n", pid);
            ConPrint(false, L"[目标] PID %lu\n", pid);
        }
    }
    for (const auto& name : targets.names) {
        ConPrint(false, L"[目标] 进程名: %s\n", name.c_str());
    }
    for (const auto& path : targets.paths) {
        ConPrint(false, L"[目标] 路径: %s\n", path.c_str());
    }
}

std::wstring ExeDir() {
    wchar_t path[MAX_PATH * 4] = {};
    const DWORD n = GetModuleFileNameW(nullptr, path, ARRAYSIZE(path));
    if (n == 0 || n >= ARRAYSIZE(path)) {
        return L".";
    }
    std::wstring full(path);
    const size_t slash = full.find_last_of(L"\\/");
    if (slash == std::wstring::npos) {
        return L".";
    }
    return full.substr(0, slash);
}

bool FileExistsBesideExe(const wchar_t* name) {
    const std::wstring path = ExeDir() + L"\\" + name;
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY);
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    Targets targets;
    if (!ParseArgs(argc, argv, &targets)) {
        PrintUsage(argc > 0 ? argv[0] : L"divert_reject.exe");
        return 1;
    }

    if (!IsElevated()) {
        ConPrint(true, L"[错误] 需要管理员权限才能加载 WinDivert 驱动。\n");
        return 1;
    }

    if (!FileExistsBesideExe(L"WinDivert.dll") || !FileExistsBesideExe(L"WinDivert64.sys")) {
        ConPrint(true,
                 L"[错误] 请将官方 WinDivert.dll 与 WinDivert64.sys 放到本程序同目录。\n");
        ConPrint(true,
                 L"       下载: https://github.com/basil00/WinDivert/releases\n");
        return 1;
    }

    if (!FinalizeTargets(&targets)) {
        return 1;
    }
    PrintTargets(targets);

    WSADATA wsa = {};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        ConPrint(true, L"[错误] WSAStartup 失败\n");
        return 1;
    }

    g_exitEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!g_exitEvent) {
        ConPrint(true, L"[错误] CreateEvent 失败 (Win32=%lu)\n", GetLastError());
        WSACleanup();
        return 1;
    }
    SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);

    g_socketHandle = WinDivertOpen(
        "true", WINDIVERT_LAYER_SOCKET, kSocketPriority,
        WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);
    if (g_socketHandle == INVALID_HANDLE_VALUE) {
        ConPrint(true, L"[错误] WinDivertOpen(SOCKET) 失败 (Win32=%lu)\n", GetLastError());
        CloseHandle(g_exitEvent);
        WSACleanup();
        return 1;
    }

    g_networkHandle = WinDivertOpen("true", WINDIVERT_LAYER_NETWORK, kNetworkPriority, 0);
    if (g_networkHandle == INVALID_HANDLE_VALUE) {
        ConPrint(true, L"[错误] WinDivertOpen(NETWORK) 失败 (Win32=%lu)\n", GetLastError());
        WinDivertClose(g_socketHandle);
        CloseHandle(g_exitEvent);
        WSACleanup();
        return 1;
    }

    {
        std::set<DWORD> pids;
        CollectTargetPids(targets, &pids);
        {
            std::lock_guard<std::mutex> lock(g_mu);
            g_targetPids.swap(pids);
        }
        SeedEndpointTables();
    }

    ConPrint(false,
             L"[运行] WinDivert 丢包中（SOCKET 映射 + NETWORK drop），Ctrl+C 退出\n");

    std::thread socketThread(SocketThreadMain);
    std::thread networkThread(NetworkThreadMain);

    bool warnedNoTarget = false;
    DWORD lastSeedTick = GetTickCount();

    while (WaitForSingleObject(g_exitEvent, kPidRefreshMs) == WAIT_TIMEOUT) {
        std::set<DWORD> pids;
        if (!CollectTargetPids(targets, &pids)) {
            break;
        }

        const bool emptyTargets = pids.empty();
        {
            std::lock_guard<std::mutex> lock(g_mu);
            g_targetPids.swap(pids);
        }

        if (emptyTargets) {
            if (!warnedNoTarget) {
                ConPrint(false, L"[等待] 未找到匹配进程，继续监视...\n");
                warnedNoTarget = true;
            }
        } else if (warnedNoTarget) {
            ConPrint(false, L"[恢复] 已重新找到目标进程\n");
            warnedNoTarget = false;
        }

        const DWORD now = GetTickCount();
        if (now - lastSeedTick >= kTableSeedMs) {
            SeedEndpointTables();
            lastSeedTick = now;
        }
    }

    g_running = false;
    WinDivertShutdown(g_socketHandle, WINDIVERT_SHUTDOWN_BOTH);
    WinDivertShutdown(g_networkHandle, WINDIVERT_SHUTDOWN_BOTH);

    if (socketThread.joinable()) {
        socketThread.join();
    }
    if (networkThread.joinable()) {
        networkThread.join();
    }

    WinDivertClose(g_socketHandle);
    WinDivertClose(g_networkHandle);
    g_socketHandle = INVALID_HANDLE_VALUE;
    g_networkHandle = INVALID_HANDLE_VALUE;

    ConPrint(false, L"[退出] 丢弃 %llu 包，放行 %llu 包\n",
             static_cast<unsigned long long>(g_dropped.load()),
             static_cast<unsigned long long>(g_passed.load()));

    CloseHandle(g_exitEvent);
    g_exitEvent = nullptr;
    WSACleanup();
    return 0;
}
