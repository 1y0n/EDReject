/*
 * tcp_kill.cpp — 基于 GetTcpTable2 + SetTcpEntry 的进程 TCP 强制断连（持续模式）
 *
 * 用法（需管理员）:
 *   tcp_kill.exe --pid  1234
 *   tcp_kill.exe --pid  100,200 --name chrome.exe,msedge.exe
 *   tcp_kill.exe --path "C:\\Path\\a.exe,C:\\Path\\b.exe"
 *   tcp_kill.exe --name chrome.exe
 *
 * 说明:
 *   - 仅处理 IPv4 TCP（SetTcpEntry 限制）
 *   - 持续轮询，发现目标进程连接即 DELETE_TCB；Ctrl+C 退出
 *   - 默认跳过 LISTEN，只掐主动连接
 *   - --pid/--path/--name 可混用（并集）；逗号分隔多值；无效项警告并跳过
 *
 * 编译 (x64 Native Tools / MSVC):
 *   cl /nologo /EHsc /W4 /utf-8 /DUNICODE /D_UNICODE tcp_kill.cpp /link iphlpapi.lib ws2_32.lib advapi32.lib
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

#include <set>
#include <string>
#include <vector>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")

namespace {

constexpr DWORD kPollMs = 300;

HANDLE g_exitEvent = nullptr;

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

const wchar_t* TcpStateName(DWORD state) {
    switch (state) {
    case MIB_TCP_STATE_CLOSED:
        return L"CLOSED";
    case MIB_TCP_STATE_LISTEN:
        return L"LISTEN";
    case MIB_TCP_STATE_SYN_SENT:
        return L"SYN_SENT";
    case MIB_TCP_STATE_SYN_RCVD:
        return L"SYN_RCVD";
    case MIB_TCP_STATE_ESTAB:
        return L"ESTABLISHED";
    case MIB_TCP_STATE_FIN_WAIT1:
        return L"FIN_WAIT1";
    case MIB_TCP_STATE_FIN_WAIT2:
        return L"FIN_WAIT2";
    case MIB_TCP_STATE_CLOSE_WAIT:
        return L"CLOSE_WAIT";
    case MIB_TCP_STATE_CLOSING:
        return L"CLOSING";
    case MIB_TCP_STATE_LAST_ACK:
        return L"LAST_ACK";
    case MIB_TCP_STATE_TIME_WAIT:
        return L"TIME_WAIT";
    case MIB_TCP_STATE_DELETE_TCB:
        return L"DELETE_TCB";
    default:
        return L"?";
    }
}

void FormatIpv4(DWORD addrNetOrder, wchar_t* out, size_t outCount) {
    IN_ADDR in = {};
    in.S_un.S_addr = addrNetOrder;
    if (InetNtopW(AF_INET, &in, out, outCount) == nullptr) {
        wcsncpy_s(out, outCount, L"?", _TRUNCATE);
    }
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

bool KillTcpForPids(const std::set<DWORD>& pids, ULONG* killedOut) {
    *killedOut = 0;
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
        MIB_TCPROW2& row = table->table[i];
        if (pids.find(row.dwOwningPid) == pids.end()) {
            continue;
        }
        // 保留监听套接字，只掐主动连接
        if (row.dwState == MIB_TCP_STATE_LISTEN) {
            continue;
        }
        if (row.dwState == MIB_TCP_STATE_DELETE_TCB) {
            continue;
        }

        MIB_TCPROW del = {};
        del.dwState = MIB_TCP_STATE_DELETE_TCB;
        del.dwLocalAddr = row.dwLocalAddr;
        del.dwLocalPort = row.dwLocalPort;
        del.dwRemoteAddr = row.dwRemoteAddr;
        del.dwRemotePort = row.dwRemotePort;

        const DWORD setErr = SetTcpEntry(&del);

        wchar_t localIp[64] = {};
        wchar_t remoteIp[64] = {};
        FormatIpv4(row.dwLocalAddr, localIp, ARRAYSIZE(localIp));
        FormatIpv4(row.dwRemoteAddr, remoteIp, ARRAYSIZE(remoteIp));
        const USHORT localPort = ntohs(static_cast<USHORT>(row.dwLocalPort));
        const USHORT remotePort = ntohs(static_cast<USHORT>(row.dwRemotePort));

        if (setErr == NO_ERROR) {
            ++(*killedOut);
            ConPrint(false,
                     L"[掐断] PID=%lu  %s:%u -> %s:%u  (%s)\n",
                     row.dwOwningPid, localIp, localPort, remoteIp, remotePort,
                     TcpStateName(row.dwState));
        } else {
            // 连接可能已自行关闭，忽略常见竞态错误
            if (setErr != ERROR_NOT_FOUND && setErr != ERROR_INVALID_PARAMETER) {
                ConPrint(true,
                         L"[警告] SetTcpEntry 失败 PID=%lu %s:%u -> %s:%u (%s) Win32=%lu\n",
                         row.dwOwningPid, localIp, localPort, remoteIp, remotePort,
                         TcpStateName(row.dwState), setErr);
            }
        }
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
    ConPrint(false, L"  - 使用 GetTcpTable2 枚举 IPv4 TCP，SetTcpEntry 强制 DELETE_TCB\n");
    ConPrint(false, L"  - 持续运行直到 Ctrl+C；进程重启后 --name/--path 会自动跟进\n");
    ConPrint(false, L"  - 跳过 LISTEN；不处理 UDP / IPv6\n");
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
        PrintUsage(argc > 0 ? argv[0] : L"tcp_kill.exe");
        return 1;
    }

    if (!IsElevated()) {
        ConPrint(true, L"[错误] 需要管理员权限才能调用 SetTcpEntry。\n");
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

    ConPrint(false, L"[运行] 持续掐断目标 IPv4 TCP（间隔 %lu ms），Ctrl+C 退出\n", kPollMs);

    ULONG totalKilled = 0;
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
            ULONG killed = 0;
            if (!KillTcpForPids(pids, &killed)) {
                break;
            }
            totalKilled += killed;
        }

        if (WaitForSingleObject(g_exitEvent, kPollMs) == WAIT_OBJECT_0) {
            break;
        }
    }

    ConPrint(false, L"[退出] 本会话共成功掐断 %lu 条连接\n", totalKilled);
    CloseHandle(g_exitEvent);
    g_exitEvent = nullptr;
    WSACleanup();
    return 0;
}
