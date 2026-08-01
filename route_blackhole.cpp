/*
 * route_blackhole.cpp — 枚举目标进程 IPv4 TCP 远端，添加整机 /32 黑路由（持续模式）
 *
 * 用法（需管理员）:
 *   route_blackhole.exe --pid  1234
 *   route_blackhole.exe --pid  100,200 --name chrome.exe,msedge.exe
 *   route_blackhole.exe --path "C:\\Path\\a.exe,C:\\Path\\b.exe"
 *   route_blackhole.exe --name chrome.exe
 *
 * 说明:
 *   - GetTcpTable2 按 PID 收集远端 IPv4；跳过 LISTEN
 *   - 过滤 0.0.0.0、127.0.0.0/8、组播 224.0.0.0/4；私网照样黑洞
 *   - CreateIpForwardEntry2：环回接口 + 下一跳 0.0.0.0 + /32
 *   - 不主动拆 TCP；Ctrl+C / 退出时删除本会话添加（或接管）的路由
 *   - --pid/--path/--name 可混用（并集）；逗号分隔多值；无效项警告并跳过
 *
 * 编译 (x64 Native Tools / MSVC):
 *   cl /nologo /EHsc /W4 /utf-8 /DUNICODE /D_UNICODE route_blackhole.cpp /link iphlpapi.lib ws2_32.lib advapi32.lib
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
#include <netioapi.h>
#include <tlhelp32.h>

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>

#include <mutex>
#include <set>
#include <string>
#include <vector>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")

namespace {

constexpr DWORD kPollMs = 300;

HANDLE g_exitEvent = nullptr;
NET_IFINDEX g_loopbackIfIndex = 0;
std::mutex g_routesMu;
std::set<ULONG> g_blackholedAddrs;  // IPv4 network byte order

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

void FormatIpv4(ULONG addrNetOrder, wchar_t* out, size_t outCount) {
    IN_ADDR in = {};
    in.S_un.S_addr = addrNetOrder;
    if (InetNtopW(AF_INET, &in, out, outCount) == nullptr) {
        wcsncpy_s(out, outCount, L"?", _TRUNCATE);
    }
}

bool ShouldSkipRemote(ULONG addrNetOrder) {
    if (addrNetOrder == 0) {
        return true;
    }
    // 127.0.0.0/8
    if ((addrNetOrder & htonl(0xFF000000u)) == htonl(0x7F000000u)) {
        return true;
    }
    // 224.0.0.0/4 组播
    if ((addrNetOrder & htonl(0xF0000000u)) == htonl(0xE0000000u)) {
        return true;
    }
    return false;
}

BOOL WINAPI ConsoleCtrlHandler(DWORD ctrlType) {
    switch (ctrlType) {
    case CTRL_C_EVENT:
    case CTRL_BREAK_EVENT:
    case CTRL_CLOSE_EVENT:
    case CTRL_LOGOFF_EVENT:
    case CTRL_SHUTDOWN_EVENT:
        if (g_exitEvent) {
            SetEvent(g_exitEvent);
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

bool FindLoopbackIfIndex(NET_IFINDEX* outIndex) {
    PMIB_IF_TABLE2 table = nullptr;
    const DWORD err = GetIfTable2(&table);
    if (err != NO_ERROR || !table) {
        ConPrint(true, L"[错误] GetIfTable2 失败 (Win32=%lu)\n", err);
        return false;
    }

    bool found = false;
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const MIB_IF_ROW2& row = table->Table[i];
        if (row.Type == IF_TYPE_SOFTWARE_LOOPBACK) {
            *outIndex = row.InterfaceIndex;
            found = true;
            break;
        }
    }
    FreeMibTable(table);

    if (!found) {
        ConPrint(true, L"[错误] 未找到环回接口\n");
    }
    return found;
}

void FillBlackholeRow(MIB_IPFORWARD_ROW2* row, ULONG addrNetOrder) {
    InitializeIpForwardEntry(row);
    row->DestinationPrefix.Prefix.si_family = AF_INET;
    row->DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
    row->DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr = addrNetOrder;
    row->DestinationPrefix.PrefixLength = 32;
    row->NextHop.si_family = AF_INET;
    row->NextHop.Ipv4.sin_family = AF_INET;
    row->NextHop.Ipv4.sin_addr.S_un.S_addr = 0;  // 0.0.0.0
    row->InterfaceIndex = g_loopbackIfIndex;
    row->Protocol = MIB_IPPROTO_NETMGMT;
    row->Origin = NlroManual;
    row->Metric = 1;
    row->ValidLifetime = 0xFFFFFFFF;
    row->PreferredLifetime = 0xFFFFFFFF;
}

bool DeleteBlackholeRoute(ULONG addrNetOrder) {
    MIB_IPFORWARD_ROW2 row = {};
    FillBlackholeRow(&row, addrNetOrder);
    const DWORD err = DeleteIpForwardEntry2(&row);
    if (err == NO_ERROR || err == ERROR_NOT_FOUND) {
        return true;
    }
    wchar_t ip[64] = {};
    FormatIpv4(addrNetOrder, ip, ARRAYSIZE(ip));
    ConPrint(true, L"[警告] 删除路由 %s/32 失败 (Win32=%lu)\n", ip, err);
    return false;
}

bool AddBlackholeRoute(ULONG addrNetOrder) {
    {
        std::lock_guard<std::mutex> lock(g_routesMu);
        if (g_blackholedAddrs.find(addrNetOrder) != g_blackholedAddrs.end()) {
            return true;
        }
    }

    MIB_IPFORWARD_ROW2 row = {};
    FillBlackholeRow(&row, addrNetOrder);
    DWORD err = CreateIpForwardEntry2(&row);

    wchar_t ip[64] = {};
    FormatIpv4(addrNetOrder, ip, ARRAYSIZE(ip));

    if (err == NO_ERROR) {
        std::lock_guard<std::mutex> lock(g_routesMu);
        g_blackholedAddrs.insert(addrNetOrder);
        ConPrint(false, L"[黑洞] 添加 %s/32 -> 环回(if=%lu)\n", ip,
                 static_cast<ULONG>(g_loopbackIfIndex));
        return true;
    }

    if (err == ERROR_OBJECT_ALREADY_EXISTS) {
        // 可能是上次异常退出残留；接管以便退出时清理
        std::lock_guard<std::mutex> lock(g_routesMu);
        g_blackholedAddrs.insert(addrNetOrder);
        ConPrint(false, L"[黑洞] 已存在，接管 %s/32\n", ip);
        return true;
    }

    ConPrint(true, L"[警告] 添加路由 %s/32 失败 (Win32=%lu)\n", ip, err);
    return false;
}

void CleanupAllBlackholeRoutes() {
    std::set<ULONG> addrs;
    {
        std::lock_guard<std::mutex> lock(g_routesMu);
        addrs.swap(g_blackholedAddrs);
    }

    ULONG ok = 0;
    for (ULONG addr : addrs) {
        if (DeleteBlackholeRoute(addr)) {
            ++ok;
            wchar_t ip[64] = {};
            FormatIpv4(addr, ip, ARRAYSIZE(ip));
            ConPrint(false, L"[清理] 删除 %s/32\n", ip);
        }
    }
    ConPrint(false, L"[退出] 已清理 %lu / %zu 条黑路由\n", ok, addrs.size());
}

bool CollectRemoteAddrs(const std::set<DWORD>& pids, std::set<ULONG>* remotes) {
    remotes->clear();
    if (pids.empty()) {
        return true;
    }

    ULONG size = 0;
    DWORD err = GetTcpTable2(nullptr, &size, FALSE);
    if (err != ERROR_INSUFFICIENT_BUFFER) {
        ConPrint(true, L"[错误] GetTcpTable2(size) 失败 (Win32=%lu)\n", err);
        return false;
    }

    std::vector<BYTE> buf(size);
    auto* table = reinterpret_cast<PMIB_TCPTABLE2>(buf.data());
    err = GetTcpTable2(table, &size, FALSE);
    if (err == ERROR_INSUFFICIENT_BUFFER) {
        buf.resize(size);
        table = reinterpret_cast<PMIB_TCPTABLE2>(buf.data());
        err = GetTcpTable2(table, &size, FALSE);
    }
    if (err != NO_ERROR) {
        ConPrint(true, L"[错误] GetTcpTable2 失败 (Win32=%lu)\n", err);
        return false;
    }

    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const MIB_TCPROW2& row = table->table[i];
        if (pids.find(row.dwOwningPid) == pids.end()) {
            continue;
        }
        if (row.dwState == MIB_TCP_STATE_LISTEN) {
            continue;
        }
        if (ShouldSkipRemote(row.dwRemoteAddr)) {
            continue;
        }
        remotes->insert(row.dwRemoteAddr);
    }
    return true;
}

void PrintUsage(const wchar_t* exe) {
    ConPrint(false, L"用法 (需管理员权限):\n");
    ConPrint(false, L"  %s --pid  <PID>[,PID...]\n", exe);
    ConPrint(false, L"  %s --path <可执行文件完整路径>[,路径...]\n", exe);
    ConPrint(false, L"  %s --name <进程名.exe>[,名称...]\n", exe);
    ConPrint(false, L"  可混用多种开关；逗号分隔多值\n");
    ConPrint(false, L"\n");
    ConPrint(false, L"说明:\n");
    ConPrint(false, L"  - 枚举目标进程 IPv4 TCP 远端，添加整机 /32 黑路由（环回不可达）\n");
    ConPrint(false, L"  - 持续运行直到 Ctrl+C；退出时删除本会话添加的路由\n");
    ConPrint(false, L"  - 跳过 0.0.0.0、127.0.0.0/8、组播；不主动拆 TCP；不处理 UDP/IPv6\n");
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

}  // namespace

int wmain(int argc, wchar_t** argv) {
    Targets targets;
    if (!ParseArgs(argc, argv, &targets)) {
        PrintUsage(argc > 0 ? argv[0] : L"route_blackhole.exe");
        return 1;
    }

    if (!IsElevated()) {
        ConPrint(true, L"[错误] 需要管理员权限才能修改系统路由表。\n");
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

    if (!FindLoopbackIfIndex(&g_loopbackIfIndex)) {
        WSACleanup();
        return 1;
    }
    ConPrint(false, L"[接口] 环回 ifIndex=%lu\n", static_cast<ULONG>(g_loopbackIfIndex));

    g_exitEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!g_exitEvent) {
        ConPrint(true, L"[错误] CreateEvent 失败 (Win32=%lu)\n", GetLastError());
        WSACleanup();
        return 1;
    }
    SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);

    ConPrint(false,
             L"[运行] 持续添加目标远端黑路由（间隔 %lu ms），Ctrl+C 退出并清理\n",
             kPollMs);

    bool warnedNoTarget = false;

    for (;;) {
        if (WaitForSingleObject(g_exitEvent, 0) == WAIT_OBJECT_0) {
            break;
        }

        std::set<DWORD> pids;
        if (!CollectTargetPids(targets, &pids)) {
            break;
        }

        if (pids.empty()) {
            if (!warnedNoTarget) {
                ConPrint(false, L"[等待] 未找到匹配进程，继续监视...\n");
                warnedNoTarget = true;
            }
        } else {
            if (warnedNoTarget) {
                ConPrint(false, L"[恢复] 已重新找到目标进程\n");
                warnedNoTarget = false;
            }

            std::set<ULONG> remotes;
            if (!CollectRemoteAddrs(pids, &remotes)) {
                break;
            }
            for (ULONG addr : remotes) {
                AddBlackholeRoute(addr);
            }
        }

        if (WaitForSingleObject(g_exitEvent, kPollMs) == WAIT_OBJECT_0) {
            break;
        }
    }

    CleanupAllBlackholeRoutes();
    CloseHandle(g_exitEvent);
    g_exitEvent = nullptr;
    WSACleanup();
    return 0;
}
