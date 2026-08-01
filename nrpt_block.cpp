/*
 * nrpt_block.cpp — 通过 NRPT 按域名列表阻断系统 DNS 解析（会话级，退出即恢复）
 *
 * 用法（需管理员）:
 *   nrpt_block.exe                         （默认加载同目录 edr_domains.txt）
 *   nrpt_block.exe --list edr_domains.txt
 *   nrpt_block.exe --domain huorong.cn
 *   nrpt_block.exe --domain a.com --domain b.com
 *   nrpt_block.exe --list edr_domains.txt --domain extra.com
 *   nrpt_block.exe --cleanup               （仅清理本工具残留规则）
 *
 * 列表文件: 每行一个域名；# 注释；空行忽略；前导 '.' 会去掉
 * 每条域名会添加 apex 与 .apex 两条 NRPT（指到 127.0.0.1）
 *
 * 编译:
 *   cl /nologo /EHsc /std:c++17 /W4 /utf-8 /DUNICODE /D_UNICODE nrpt_block.cpp /Fe:nrpt_block.exe /link advapi32.lib crypt32.lib
 */

#define WIN32_LEAN_AND_MEAN
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>

#include <algorithm>
#include <set>
#include <string>
#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")

namespace {

constexpr wchar_t kRuleTag[] = L"EDReject-nrpt-block";
constexpr wchar_t kDefaultListName[] = L"edr_domains.txt";
constexpr wchar_t kBlackholeDns[] = L"127.0.0.1";

HANDLE g_exitEvent = nullptr;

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

std::wstring PsSingleQuote(const std::wstring& s) {
    std::wstring out;
    out.reserve(s.size() + 8);
    for (wchar_t c : s) {
        if (c == L'\'') {
            out += L"''";
        } else {
            out += c;
        }
    }
    return out;
}

std::wstring ToLowerAscii(std::wstring s) {
    for (wchar_t& c : s) {
        if (c >= L'A' && c <= L'Z') {
            c = static_cast<wchar_t>(c - L'A' + L'a');
        }
    }
    return s;
}

std::wstring Trim(std::wstring s) {
    while (!s.empty() && (s.front() == L' ' || s.front() == L'\t' || s.front() == L'\r')) {
        s.erase(s.begin());
    }
    while (!s.empty() && (s.back() == L' ' || s.back() == L'\t' || s.back() == L'\r')) {
        s.pop_back();
    }
    return s;
}

// 规范化为不带前导 '.' 的根域名；非法则返回空
std::wstring NormalizeDomain(std::wstring d) {
    d = Trim(d);
    if (d.empty() || d[0] == L'#') {
        return {};
    }
    // 去掉行内注释
    const size_t hash = d.find(L'#');
    if (hash != std::wstring::npos) {
        d = Trim(d.substr(0, hash));
    }
    if (d.empty()) {
        return {};
    }
    // 去掉 URL 前缀
    if (d.rfind(L"http://", 0) == 0) {
        d = d.substr(7);
    } else if (d.rfind(L"https://", 0) == 0) {
        d = d.substr(8);
    }
    const size_t slash = d.find(L'/');
    if (slash != std::wstring::npos) {
        d = d.substr(0, slash);
    }
    while (!d.empty() && d[0] == L'.') {
        d.erase(0, 1);
    }
    // 去掉通配
    if (!d.empty() && d[0] == L'*') {
        d.erase(0, 1);
        while (!d.empty() && d[0] == L'.') {
            d.erase(0, 1);
        }
    }
    d = ToLowerAscii(Trim(d));
    if (d.empty() || d.find(L' ') != std::wstring::npos) {
        return {};
    }
    // 至少含一个点，或允许短标签（少见）；要求含字母数字
    bool hasDot = d.find(L'.') != std::wstring::npos;
    if (!hasDot) {
        return {};
    }
    return d;
}

bool AddDomainUnique(std::vector<std::wstring>* domains, std::set<std::wstring>* seen,
                     const std::wstring& raw) {
    const std::wstring d = NormalizeDomain(raw);
    if (d.empty()) {
        return false;
    }
    if (!seen->insert(d).second) {
        return false;
    }
    domains->push_back(d);
    return true;
}

bool LoadDomainListFile(const std::wstring& path, std::vector<std::wstring>* domains,
                        std::set<std::wstring>* seen) {
    const std::wstring full = NormalizePath(path);
    FILE* fp = nullptr;
    if (_wfopen_s(&fp, full.c_str(), L"rb") != 0 || !fp) {
        ConPrint(true, L"[错误] 无法打开列表文件: %s\n", full.c_str());
        return false;
    }

    // 支持 UTF-8（含 BOM）与 UTF-16LE BOM
    std::string bytes;
    {
        char buf[4096];
        size_t n = 0;
        while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) {
            bytes.append(buf, n);
        }
    }
    fclose(fp);

    std::wstring content;
    if (bytes.size() >= 2 && (unsigned char)bytes[0] == 0xFF && (unsigned char)bytes[1] == 0xFE) {
        content.assign(reinterpret_cast<const wchar_t*>(bytes.data() + 2),
                       (bytes.size() - 2) / sizeof(wchar_t));
    } else {
        const char* src = bytes.data();
        int srcLen = static_cast<int>(bytes.size());
        if (bytes.size() >= 3 && (unsigned char)bytes[0] == 0xEF && (unsigned char)bytes[1] == 0xBB &&
            (unsigned char)bytes[2] == 0xBF) {
            src += 3;
            srcLen -= 3;
        }
        if (srcLen > 0) {
            const int need = MultiByteToWideChar(CP_UTF8, 0, src, srcLen, nullptr, 0);
            if (need > 0) {
                content.resize(need);
                MultiByteToWideChar(CP_UTF8, 0, src, srcLen, &content[0], need);
            }
        }
    }

    size_t added = 0;
    size_t lineStart = 0;
    while (lineStart <= content.size()) {
        size_t lineEnd = content.find(L'\n', lineStart);
        if (lineEnd == std::wstring::npos) {
            lineEnd = content.size();
        }
        std::wstring line = content.substr(lineStart, lineEnd - lineStart);
        if (!line.empty() && line.back() == L'\r') {
            line.pop_back();
        }
        if (AddDomainUnique(domains, seen, line)) {
            ++added;
        }
        if (lineEnd == content.size()) {
            break;
        }
        lineStart = lineEnd + 1;
    }

    ConPrint(false, L"[列表] %s → 载入 %zu 个域名\n", full.c_str(), added);
    return true;
}

bool RunPowerShell(const std::wstring& script, DWORD* outExitCode) {
    const BYTE* bytes = reinterpret_cast<const BYTE*>(script.data());
    const DWORD byteLen = static_cast<DWORD>(script.size() * sizeof(wchar_t));
    DWORD b64Len = 0;
    if (!CryptBinaryToStringW(bytes, byteLen, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr,
                              &b64Len)) {
        ConPrint(true, L"[错误] CryptBinaryToStringW(size) 失败 (Win32=%lu)\n", GetLastError());
        return false;
    }
    std::wstring b64(b64Len, L'\0');
    if (!CryptBinaryToStringW(bytes, byteLen, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, &b64[0],
                              &b64Len)) {
        ConPrint(true, L"[错误] CryptBinaryToStringW 失败 (Win32=%lu)\n", GetLastError());
        return false;
    }
    while (!b64.empty() && (b64.back() == L'\0' || b64.back() == L'\r' || b64.back() == L'\n')) {
        b64.pop_back();
    }

    std::wstring cmdLine =
        L"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ";
    cmdLine += b64;

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(nullptr, &cmdLine[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr,
                        nullptr, &si, &pi)) {
        ConPrint(true, L"[错误] 无法启动 powershell.exe (Win32=%lu)\n", GetLastError());
        return false;
    }
    CloseHandle(pi.hThread);
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    if (outExitCode) {
        *outExitCode = code;
    }
    return true;
}

std::wstring BuildInstallScript(const std::vector<std::wstring>& domains) {
    const std::wstring tag = PsSingleQuote(kRuleTag);
    const std::wstring dns = PsSingleQuote(kBlackholeDns);

    std::wstring s;
    s += L"$ErrorActionPreference='Stop';";
    s += L"$tag='";
    s += tag;
    s += L"';";
    s += L"$dns='";
    s += dns;
    s += L"';";
    s += L"Get-DnsClientNrptRule -ErrorAction SilentlyContinue | "
         L"Where-Object { $_.Comment -eq $tag } | "
         L"ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force -ErrorAction SilentlyContinue };";
    s += L"$domains=@(";
    for (size_t i = 0; i < domains.size(); ++i) {
        if (i) {
            s += L",";
        }
        s += L"'";
        s += PsSingleQuote(domains[i]);
        s += L"'";
    }
    s += L");";
    s += L"$i=0; foreach($d in $domains){";
    s += L"  $i++;";
    s += L"  Add-DnsClientNrptRule -Namespace $d -NameServers $dns -DisplayName ($tag+'-'+$i+'a') -Comment $tag | Out-Null;";
    s += L"  Add-DnsClientNrptRule -Namespace ('.'+$d) -NameServers $dns -DisplayName ($tag+'-'+$i+'s') -Comment $tag | Out-Null;";
    s += L"}";
    s += L"Clear-DnsClientCache -ErrorAction SilentlyContinue;";
    s += L"exit 0";
    return s;
}

std::wstring BuildCleanupScript() {
    const std::wstring tag = PsSingleQuote(kRuleTag);
    std::wstring s;
    s += L"$ErrorActionPreference='Continue';";
    s += L"$tag='";
    s += tag;
    s += L"';";
    s += L"$rules = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | "
         L"Where-Object { $_.Comment -eq $tag });";
    s += L"foreach ($r in $rules) { Remove-DnsClientNrptRule -Name $r.Name -Force "
         L"-ErrorAction SilentlyContinue };";
    s += L"Clear-DnsClientCache -ErrorAction SilentlyContinue;";
    s += L"exit 0";
    return s;
}

bool InstallRules(const std::vector<std::wstring>& domains) {
    if (domains.empty()) {
        ConPrint(true, L"[错误] 域名列表为空\n");
        return false;
    }
    ConPrint(false, L"[NRPT] 准备添加 %zu 个域名（每个 2 条规则）-> %s\n", domains.size(),
             kBlackholeDns);
    for (const auto& d : domains) {
        ConPrint(false, L"  - %s / .%s\n", d.c_str(), d.c_str());
    }
    DWORD code = 1;
    if (!RunPowerShell(BuildInstallScript(domains), &code) || code != 0) {
        ConPrint(true, L"[错误] 安装 NRPT 规则失败 (exit=%lu)。需 Windows 8+/10/11 且管理员。\n",
                 code);
        return false;
    }
    ConPrint(false, L"[NRPT] 已生效。共约 %zu 条规则。\n", domains.size() * 2);
    return true;
}

bool CleanupRules() {
    ConPrint(false, L"[NRPT] 正在移除本工具规则 (Comment=%s)...\n", kRuleTag);
    DWORD code = 1;
    if (!RunPowerShell(BuildCleanupScript(), &code)) {
        return false;
    }
    ConPrint(false, L"[NRPT] 清理完成。\n");
    return true;
}

void PrintUsage(const wchar_t* exe) {
    ConPrint(false, L"用法 (需管理员权限):\n");
    ConPrint(false, L"  %s\n", exe);
    ConPrint(false, L"  %s --list <文件>           从列表加载域名（默认同目录 edr_domains.txt）\n",
             exe);
    ConPrint(false, L"  %s --domain <域名>         可多次指定；可与 --list 叠加\n", exe);
    ConPrint(false, L"  %s --cleanup               仅清理本工具残留 NRPT 规则\n", exe);
    ConPrint(false, L"\n");
    ConPrint(false, L"说明:\n");
    ConPrint(false, L"  - 无参数时优先加载同目录 %s\n", kDefaultListName);
    ConPrint(false, L"  - 通过 NRPT 将域名/后缀解析导向 %s\n", kBlackholeDns);
    ConPrint(false, L"  - 仅影响 Windows DNS Client；DoH/自建 DNS 不受影响\n");
    ConPrint(false, L"  - Ctrl+C 退出时自动删除规则并刷新 DNS 缓存\n");
}

struct Options {
    bool cleanupOnly = false;
    bool help = false;
    bool listSpecified = false;
    std::wstring listPath;
    std::vector<std::wstring> cliDomains;
};

bool ParseArgs(int argc, wchar_t** argv, Options* opt) {
    for (int i = 1; i < argc; ++i) {
        const std::wstring arg = argv[i];
        if (arg == L"--help" || arg == L"-h" || arg == L"/?") {
            opt->help = true;
            return true;
        }
        if (arg == L"--cleanup") {
            opt->cleanupOnly = true;
            continue;
        }
        if (arg == L"--list") {
            if (i + 1 >= argc) {
                ConPrint(true, L"[错误] --list 需要文件路径\n");
                return false;
            }
            opt->listPath = argv[++i];
            opt->listSpecified = true;
            continue;
        }
        if (arg == L"--domain") {
            if (i + 1 >= argc) {
                ConPrint(true, L"[错误] --domain 需要参数\n");
                return false;
            }
            opt->cliDomains.push_back(argv[++i]);
            continue;
        }
        ConPrint(true, L"[错误] 未知参数: %s\n", arg.c_str());
        return false;
    }
    return true;
}

bool ResolveDomains(const Options& opt, std::vector<std::wstring>* domains) {
    domains->clear();
    std::set<std::wstring> seen;

    std::wstring listPath = opt.listPath;
    const bool useDefaultList = !opt.listSpecified && opt.cliDomains.empty();

    if (opt.listSpecified || useDefaultList) {
        if (listPath.empty()) {
            listPath = ExeDir() + L"\\" + kDefaultListName;
        } else if (listPath.find(L'\\') == std::wstring::npos &&
                   listPath.find(L'/') == std::wstring::npos) {
            // 相对文件名：先试 CWD，再试 exe 目录
            if (!FileExists(listPath)) {
                const std::wstring beside = ExeDir() + L"\\" + listPath;
                if (FileExists(beside)) {
                    listPath = beside;
                }
            }
        }

        if (useDefaultList && !FileExists(listPath)) {
            ConPrint(true, L"[错误] 未找到默认列表: %s\n", listPath.c_str());
            ConPrint(true, L"       请放置 edr_domains.txt，或使用 --domain / --list\n");
            return false;
        }
        if (!LoadDomainListFile(listPath, domains, &seen)) {
            return false;
        }
    }

    for (const auto& raw : opt.cliDomains) {
        if (!AddDomainUnique(domains, &seen, raw)) {
            const std::wstring n = NormalizeDomain(raw);
            if (n.empty()) {
                ConPrint(true, L"[错误] 无效域名: %s\n", raw.c_str());
                return false;
            }
            // 重复则跳过
        }
    }

    if (domains->empty()) {
        ConPrint(true, L"[错误] 没有可阻断的域名\n");
        return false;
    }
    return true;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    Options opt;
    if (!ParseArgs(argc, argv, &opt) || opt.help) {
        PrintUsage(argc > 0 ? argv[0] : L"nrpt_block.exe");
        return opt.help ? 0 : 1;
    }

    if (!IsElevated()) {
        ConPrint(true, L"[错误] 请以管理员身份运行\n");
        return 1;
    }

    if (opt.cleanupOnly) {
        return CleanupRules() ? 0 : 1;
    }

    std::vector<std::wstring> domains;
    if (!ResolveDomains(opt, &domains)) {
        return 1;
    }

    g_exitEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!g_exitEvent) {
        ConPrint(true, L"[错误] CreateEvent 失败 (Win32=%lu)\n", GetLastError());
        return 1;
    }
    SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);

    if (!InstallRules(domains)) {
        CloseHandle(g_exitEvent);
        g_exitEvent = nullptr;
        return 1;
    }

    ConPrint(false, L"\n阻断中: %zu 个域名。按 Ctrl+C 退出并恢复解析...\n", domains.size());
    WaitForSingleObject(g_exitEvent, INFINITE);

    CleanupRules();
    CloseHandle(g_exitEvent);
    g_exitEvent = nullptr;
    return 0;
}
