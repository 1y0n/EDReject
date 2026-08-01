/*
 * wfp_block.cpp — 基于 WFP 的进程出站断网工具（会话级，退出即恢复）
 *
 * 用法（需管理员）:
 *   wfp_block.exe --pid  1234
 *   wfp_block.exe --pid  100,200 --name chrome.exe,msedge.exe
 *   wfp_block.exe --path "C:\\Path\\a.exe,C:\\Path\\b.exe"
 *   wfp_block.exe --name chrome.exe
 *
 * 说明:
 *   - --pid/--path/--name 可混用（并集）；逗号分隔多值；无效项警告并跳过
 *
 * 编译 (x64 Native Tools / MSVC):
 *   cl /nologo /EHsc /W4 /utf-8 /DUNICODE /D_UNICODE wfp_block.cpp /link fwpuclnt.lib advapi32.lib
 */

#define WIN32_LEAN_AND_MEAN
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <windows.h>
#include <fwpmu.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <vector>
#include <string>
#include <set>

#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "advapi32.lib")

namespace {

// 固定子层 GUID，便于识别本工具添加的规则
// {8F3C9A21-6B4E-4D91-9C2A-71E8B0D4F5A6}
static const GUID kSublayerKey = {
    0x8f3c9a21, 0x6b4e, 0x4d91,
    {0x9c, 0x2a, 0x71, 0xe8, 0xb0, 0xd4, 0xf5, 0xa6}};

HANDLE g_engine = nullptr;
HANDLE g_exitEvent = nullptr;

struct Targets {
    std::vector<DWORD> pids;
    std::vector<std::wstring> paths;
    std::vector<std::wstring> names;
};

// 用 WriteConsoleW 输出，避免控制台代码页导致中文乱码/空白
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
    // 重定向到管道/文件时写 UTF-16LE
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

void PrintLastFwpmError(const wchar_t* what, DWORD err) {
    ConPrint(true, L"[错误] %s 失败 (0x%08X)\n", what, err);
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

bool FileExists(const std::wstring& path) {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY);
}

bool PathFromPid(DWORD pid, std::wstring* outPath, bool quiet) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) {
        if (!quiet) {
            ConPrint(true, L"[警告] 无法打开 PID %lu (Win32=%lu)\n", pid, GetLastError());
        }
        return false;
    }

    wchar_t buf[MAX_PATH * 4] = {};
    DWORD size = ARRAYSIZE(buf);
    const BOOL ok = QueryFullProcessImageNameW(process, 0, buf, &size);
    CloseHandle(process);

    if (!ok) {
        if (!quiet) {
            ConPrint(true, L"[警告] 查询 PID %lu 路径失败 (Win32=%lu)\n", pid, GetLastError());
        }
        return false;
    }

    *outPath = NormalizePath(buf);
    return true;
}

bool PathsFromProcessName(const std::wstring& name, std::vector<std::wstring>* outPaths) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        ConPrint(true, L"[错误] CreateToolhelp32Snapshot 失败 (Win32=%lu)\n", GetLastError());
        return false;
    }

    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);
    std::set<std::wstring> unique;

    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, name.c_str()) != 0) {
                continue;
            }
            std::wstring path;
            if (PathFromPid(pe.th32ProcessID, &path, true)) {
                unique.insert(path);
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);

    outPaths->assign(unique.begin(), unique.end());
    return true;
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

DWORD AddBlockFiltersForApp(HANDLE engine, const FWP_BYTE_BLOB* appId, const std::wstring& pathLabel) {
    FWPM_FILTER_CONDITION0 cond = {};
    cond.fieldKey = FWPM_CONDITION_ALE_APP_ID;
    cond.matchType = FWP_MATCH_EQUAL;
    cond.conditionValue.type = FWP_BYTE_BLOB_TYPE;
    cond.conditionValue.byteBlob = const_cast<FWP_BYTE_BLOB*>(appId);

    const GUID layers[] = {
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    };
    const wchar_t* layerNames[] = {L"IPv4", L"IPv6"};

    for (size_t i = 0; i < ARRAYSIZE(layers); ++i) {
        std::wstring filterName = L"wfp_block outbound ";
        filterName += layerNames[i];
        filterName += L" — ";
        filterName += pathLabel;

        FWPM_FILTER0 filter = {};
        filter.layerKey = layers[i];
        filter.subLayerKey = kSublayerKey;
        filter.displayData.name = const_cast<wchar_t*>(filterName.c_str());
        filter.displayData.description = const_cast<wchar_t*>(L"Session outbound block by AppId");
        filter.action.type = FWP_ACTION_BLOCK;
        filter.weight.type = FWP_EMPTY;
        filter.numFilterConditions = 1;
        filter.filterCondition = &cond;

        UINT64 filterId = 0;
        const DWORD err = FwpmFilterAdd0(engine, &filter, nullptr, &filterId);
        if (err != ERROR_SUCCESS) {
            PrintLastFwpmError(L"FwpmFilterAdd0", err);
            return err;
        }
        ConPrint(false, L"  + 已添加 %s 出站阻断过滤器 (id=%llu)\n", layerNames[i],
                 static_cast<unsigned long long>(filterId));
    }
    return ERROR_SUCCESS;
}

DWORD InstallBlocks(HANDLE engine, const std::vector<std::wstring>& paths) {
    FWPM_SUBLAYER0 sublayer = {};
    sublayer.subLayerKey = kSublayerKey;
    sublayer.displayData.name = const_cast<wchar_t*>(L"wfp_block");
    sublayer.displayData.description = const_cast<wchar_t*>(L"Temporary outbound block sublayer");
    sublayer.weight = 0x8000;

    DWORD err = FwpmSubLayerAdd0(engine, &sublayer, nullptr);
    // 同会话内重复添加会失败；动态会话通常不会残留，忽略“已存在”
    if (err != ERROR_SUCCESS && err != FWP_E_ALREADY_EXISTS) {
        PrintLastFwpmError(L"FwpmSubLayerAdd0", err);
        return err;
    }

    err = FwpmTransactionBegin0(engine, 0);
    if (err != ERROR_SUCCESS) {
        PrintLastFwpmError(L"FwpmTransactionBegin0", err);
        return err;
    }

    for (const auto& path : paths) {
        FWP_BYTE_BLOB* appId = nullptr;
        err = FwpmGetAppIdFromFileName0(path.c_str(), &appId);
        if (err != ERROR_SUCCESS) {
            PrintLastFwpmError(L"FwpmGetAppIdFromFileName0", err);
            FwpmTransactionAbort0(engine);
            return err;
        }

        ConPrint(false, L"[阻断] %s\n", path.c_str());
        err = AddBlockFiltersForApp(engine, appId, path);
        FwpmFreeMemory0(reinterpret_cast<void**>(&appId));
        if (err != ERROR_SUCCESS) {
            FwpmTransactionAbort0(engine);
            return err;
        }
    }

    err = FwpmTransactionCommit0(engine);
    if (err != ERROR_SUCCESS) {
        PrintLastFwpmError(L"FwpmTransactionCommit0", err);
        return err;
    }
    return ERROR_SUCCESS;
}

void PrintUsage(const wchar_t* exe) {
    ConPrint(false, L"用法 (需管理员权限):\n");
    ConPrint(false, L"  %s --pid  <PID>[,PID...]\n", exe);
    ConPrint(false, L"  %s --path <可执行文件完整路径>[,路径...]\n", exe);
    ConPrint(false, L"  %s --name <进程名.exe>[,名称...]\n", exe);
    ConPrint(false, L"  可混用多种开关；逗号分隔多值\n");
    ConPrint(false, L"\n");
    ConPrint(false, L"说明:\n");
    ConPrint(false, L"  - 仅阻断出站连接 (IPv4/IPv6)\n");
    ConPrint(false, L"  - 按可执行文件路径匹配 (同路径所有实例都会断网)\n");
    ConPrint(false, L"  - 本进程退出或 Ctrl+C 后自动恢复网络\n");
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

        if (flag == L"--pid" || flag == L"-pid") {
            for (const auto& p : parts) {
                DWORD pid = 0;
                if (!ParsePidToken(p, &pid)) {
                    ConPrint(true, L"[警告] 无效 PID，已跳过: %s\n", p.c_str());
                    continue;
                }
                targets->pids.push_back(pid);
            }
            sawAny = true;
        } else if (flag == L"--path" || flag == L"-path") {
            for (const auto& p : parts) {
                targets->paths.push_back(p);
            }
            sawAny = true;
        } else if (flag == L"--name" || flag == L"-name") {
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

bool ResolveTargets(const Targets& targets, std::vector<std::wstring>* paths) {
    std::set<std::wstring> unique;
    auto addPath = [&](const std::wstring& p) {
        for (const auto& existing : unique) {
            if (_wcsicmp(existing.c_str(), p.c_str()) == 0) {
                return;
            }
        }
        unique.insert(p);
    };

    for (DWORD pid : targets.pids) {
        std::wstring path;
        if (!PathFromPid(pid, &path, false)) {
            continue;
        }
        ConPrint(false, L"[目标] PID %lu -> %s\n", pid, path.c_str());
        addPath(path);
    }

    for (const auto& raw : targets.paths) {
        const std::wstring full = NormalizePath(raw);
        if (!FileExists(full)) {
            ConPrint(true, L"[警告] 文件不存在，已跳过: %s\n", full.c_str());
            continue;
        }
        ConPrint(false, L"[目标] 路径: %s\n", full.c_str());
        addPath(full);
    }

    for (const auto& name : targets.names) {
        std::vector<std::wstring> found;
        if (!PathsFromProcessName(name, &found)) {
            return false;
        }
        if (found.empty()) {
            ConPrint(true, L"[警告] 未找到名为 \"%s\" 的进程，已跳过\n", name.c_str());
            continue;
        }
        for (const auto& p : found) {
            ConPrint(false, L"[目标] 进程名 %s -> %s\n", name.c_str(), p.c_str());
            addPath(p);
        }
    }

    paths->assign(unique.begin(), unique.end());
    if (paths->empty()) {
        ConPrint(true, L"[错误] 没有有效目标\n");
        return false;
    }
    return true;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    Targets targets;
    if (!ParseArgs(argc, argv, &targets)) {
        PrintUsage(argc > 0 ? argv[0] : L"wfp_block.exe");
        return 1;
    }

    if (!IsElevated()) {
        ConPrint(true, L"[错误] 请以管理员身份运行\n");
        return 1;
    }

    std::vector<std::wstring> paths;
    if (!ResolveTargets(targets, &paths)) {
        return 1;
    }

    g_exitEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!g_exitEvent) {
        ConPrint(true, L"[错误] CreateEvent 失败 (Win32=%lu)\n", GetLastError());
        return 1;
    }

    if (!SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE)) {
        ConPrint(true, L"[错误] SetConsoleCtrlHandler 失败 (Win32=%lu)\n", GetLastError());
        CloseHandle(g_exitEvent);
        return 1;
    }

    FWPM_SESSION0 session = {};
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    session.displayData.name = const_cast<wchar_t*>(L"wfp_block");
    session.displayData.description = const_cast<wchar_t*>(L"Temporary process outbound blocker");

    DWORD err = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &g_engine);
    if (err != ERROR_SUCCESS) {
        PrintLastFwpmError(L"FwpmEngineOpen0", err);
        CloseHandle(g_exitEvent);
        return 1;
    }

    err = InstallBlocks(g_engine, paths);
    if (err != ERROR_SUCCESS) {
        FwpmEngineClose0(g_engine);
        g_engine = nullptr;
        CloseHandle(g_exitEvent);
        return 1;
    }

    ConPrint(false, L"\n断网已生效。按 Ctrl+C 退出并自动恢复网络...\n");
    WaitForSingleObject(g_exitEvent, INFINITE);

    ConPrint(false, L"正在清理 WFP 会话过滤器...\n");
    FwpmEngineClose0(g_engine);
    g_engine = nullptr;
    CloseHandle(g_exitEvent);
    g_exitEvent = nullptr;

    ConPrint(false, L"已恢复。\n");
    return 0;
}
