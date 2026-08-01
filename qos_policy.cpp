// qos_policy.cpp - Per-process QoS throttle (near-disconnect bandwidth limit)
// Build (x64 Native Tools / VS DevShell):
//   cl /EHsc /std:c++17 /O2 /W3 /DUNICODE /D_UNICODE /Fe:qos_policy.exe qos_policy.cpp
//      ole32.lib oleaut32.lib wbemuuid.lib iphlpapi.lib ws2_32.lib advapi32.lib shell32.lib
//
// Usage:
//   qos_policy --pid <pid>[,pid...]  [--rate <bps>] [--backend auto|netqos|registry|tc]
//   qos_policy --exe <path>[,path...] [--rate <bps>] [--backend auto|netqos|registry|tc]
//   qos_policy --pid 100,200 --exe C:\a.exe,C:\b.exe
//   --pid/--exe 可混用；逗号分隔多值；无效项警告并跳过

#define WIN32_LEAN_AND_MEAN
#define _WIN32_DCOM
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <shellapi.h>
#include <iphlpapi.h>
#include <ws2tcpip.h>
#include <wbemidl.h>
#include <comdef.h>
#include <tlhelp32.h>
#include <ntddndis.h>
#include <traffic.h>
#include <qos.h>

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <set>
#include <atomic>
#include <algorithm>
#include <functional>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")

namespace {

constexpr uint64_t kDefaultRateBps = 8000; // 8 Kbps ~ 1 KB/s
constexpr DWORD kTcPollMs = 1500;

enum class Backend { Auto, NetQos, Registry, Tc };

struct Options {
    std::vector<DWORD> pids;
    std::vector<std::wstring> exes;
    uint64_t rateBps = kDefaultRateBps;
    Backend backend = Backend::Auto;
};

struct ActivePolicy {
    Backend kind = Backend::Auto;
    std::wstring name;
    std::wstring appPath;
    DWORD pid = 0;
    uint64_t rateBps = 0;
    bool tcActive = false;
};

std::vector<ActivePolicy> g_policies;
std::atomic<bool> g_running{true};
std::atomic<bool> g_cleaned{false};

void PrintLastError(const wchar_t* what, DWORD err = GetLastError()) {
    wchar_t* msg = nullptr;
    FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                       FORMAT_MESSAGE_IGNORE_INSERTS,
                   nullptr, err, 0, reinterpret_cast<LPWSTR>(&msg), 0, nullptr);
    fwprintf(stderr, L"[!] %s (err=%lu): %s", what, err, msg ? msg : L"(unknown)\n");
    if (msg) LocalFree(msg);
}

bool IsElevated() {
    BOOL elevated = FALSE;
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION te{};
    DWORD len = 0;
    if (GetTokenInformation(token, TokenElevation, &te, sizeof(te), &len)) {
        elevated = te.TokenIsElevated;
    }
    CloseHandle(token);
    return elevated == TRUE;
}

std::wstring ToLower(std::wstring s) {
    for (auto& c : s) c = static_cast<wchar_t>(towlower(c));
    return s;
}

std::wstring GetProcessImagePath(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) {
        PrintLastError(L"OpenProcess");
        return {};
    }
    wchar_t buf[MAX_PATH * 4];
    DWORD size = static_cast<DWORD>(std::size(buf));
    std::wstring path;
    if (QueryFullProcessImageNameW(h, 0, buf, &size)) {
        path.assign(buf, size);
    } else {
        PrintLastError(L"QueryFullProcessImageNameW");
    }
    CloseHandle(h);
    return path;
}

bool FileExists(const std::wstring& path) {
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

std::wstring NormalizePath(std::wstring path) {
    wchar_t full[MAX_PATH * 4];
    DWORD n = GetFullPathNameW(path.c_str(), static_cast<DWORD>(std::size(full)), full, nullptr);
    if (n > 0 && n < std::size(full)) path.assign(full, n);
    return path;
}

std::wstring MakePolicyName(DWORD pid, const std::wstring& exe) {
    wchar_t buf[128];
    if (pid) {
        swprintf_s(buf, L"EDReject-%lu", pid);
    } else {
        size_t h = std::hash<std::wstring>{}(ToLower(exe));
        swprintf_s(buf, L"EDReject-%08X", static_cast<unsigned>(h & 0xFFFFFFFFu));
    }
    return buf;
}

// ---------- NetQos via WMI (same CIM as New-NetQosPolicy) ----------

class ComInit {
public:
    ComInit() {
        hr_ = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        if (SUCCEEDED(hr_)) {
            CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_DEFAULT,
                                 RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE, nullptr);
        }
    }
    ~ComInit() {
        if (SUCCEEDED(hr_)) CoUninitialize();
    }
    bool ok() const { return SUCCEEDED(hr_) || hr_ == S_FALSE || hr_ == RPC_E_CHANGED_MODE; }

private:
    HRESULT hr_;
};

std::wstring HresultString(HRESULT hr) {
    wchar_t buf[64];
    swprintf_s(buf, L"hr=0x%08lX", static_cast<unsigned long>(hr));
    return buf;
}

bool ConnectNetQosWmi(IWbemLocator** locOut, IWbemServices** svcOut, std::wstring* errOut) {
    *locOut = nullptr;
    *svcOut = nullptr;

    IWbemLocator* loc = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator,
                                  reinterpret_cast<void**>(&loc));
    if (FAILED(hr)) {
        if (errOut) *errOut = L"CoCreateInstance(WbemLocator) failed " + HresultString(hr);
        return false;
    }

    IWbemServices* svc = nullptr;
    // Same namespace used by New-NetQosPolicy / NetQos CIM provider
    hr = loc->ConnectServer(_bstr_t(L"ROOT\\StandardCimv2"), nullptr, nullptr, nullptr, 0, nullptr,
                            nullptr, &svc);
    if (FAILED(hr)) {
        loc->Release();
        if (errOut) *errOut = L"ConnectServer ROOT\\StandardCimv2 failed " + HresultString(hr);
        return false;
    }

    hr = CoSetProxyBlanket(svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL,
                           RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
    if (FAILED(hr)) {
        svc->Release();
        loc->Release();
        if (errOut) *errOut = L"CoSetProxyBlanket failed " + HresultString(hr);
        return false;
    }

    *locOut = loc;
    *svcOut = svc;
    return true;
}

std::wstring NetQosInstancePath(const std::wstring& name) {
    // Object path for MSFT_NetQosPolicySettingData key property Name
    std::wstring path = L"MSFT_NetQosPolicySettingData.Name=\"";
    for (wchar_t c : name) {
        if (c == L'\\' || c == L'"') path += L'\\';
        path += c;
    }
    path += L"\"";
    return path;
}

bool NetQosDeleteInstance(IWbemServices* svc, const std::wstring& name) {
    return SUCCEEDED(svc->DeleteInstance(_bstr_t(NetQosInstancePath(name).c_str()), 0, nullptr, nullptr));
}

bool NetQosInstallViaWmi(const std::wstring& name, const std::wstring& appPath, uint64_t rateBps,
                         std::wstring* errOut) {
    ComInit com;
    if (!com.ok()) {
        if (errOut) *errOut = L"CoInitializeEx failed";
        return false;
    }

    IWbemLocator* loc = nullptr;
    IWbemServices* svc = nullptr;
    if (!ConnectNetQosWmi(&loc, &svc, errOut)) return false;

    // Equivalent to Remove-NetQosPolicy -PolicyStore ActiveStore (ignore missing)
    NetQosDeleteInstance(svc, name);

    IWbemClassObject* cls = nullptr;
    HRESULT hr = svc->GetObject(_bstr_t(L"MSFT_NetQosPolicySettingData"), 0, nullptr, &cls, nullptr);
    if (FAILED(hr)) {
        svc->Release();
        loc->Release();
        if (errOut) *errOut = L"GetObject MSFT_NetQosPolicySettingData failed " + HresultString(hr);
        return false;
    }

    IWbemClassObject* inst = nullptr;
    hr = cls->SpawnInstance(0, &inst);
    cls->Release();
    if (FAILED(hr)) {
        svc->Release();
        loc->Release();
        if (errOut) *errOut = L"SpawnInstance failed " + HresultString(hr);
        return false;
    }

    auto putStr = [&](const wchar_t* prop, const wchar_t* val) -> bool {
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_BSTR;
        v.bstrVal = SysAllocString(val);
        HRESULT phr = inst->Put(prop, 0, &v, 0);
        VariantClear(&v);
        return SUCCEEDED(phr);
    };
    auto putU64 = [&](const wchar_t* prop, uint64_t val) -> bool {
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_UI8;
        v.ullVal = val;
        HRESULT phr = inst->Put(prop, 0, &v, 0);
        VariantClear(&v);
        return SUCCEEDED(phr);
    };
    auto putU32 = [&](const wchar_t* prop, uint32_t val) -> bool {
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_I4;
        v.lVal = static_cast<LONG>(val);
        HRESULT phr = inst->Put(prop, 0, &v, 0);
        VariantClear(&v);
        return SUCCEEDED(phr);
    };

    // Mirror: New-NetQosPolicy -Name ... -AppPathNameMatchCondition ...
    //         -ThrottleRateActionBitsPerSecond ... -PolicyStore ActiveStore
    // ThrottleRateAction unit for this CIM class: bits per second (same as the cmdlet).
    // NetworkProfile: 0 = All (matches cmdlet default NetworkProfile All)
    bool propsOk = putStr(L"Name", name.c_str()) &&
                   putStr(L"AppPathNameMatchCondition", appPath.c_str()) &&
                   putU64(L"ThrottleRateAction", rateBps) && putU32(L"NetworkProfile", 0);
    if (!propsOk) {
        inst->Release();
        svc->Release();
        loc->Release();
        if (errOut) *errOut = L"Failed to set MSFT_NetQosPolicySettingData properties";
        return false;
    }

    hr = svc->PutInstance(inst, WBEM_FLAG_CREATE_OR_UPDATE, nullptr, nullptr);
    inst->Release();

    if (FAILED(hr)) {
        svc->Release();
        loc->Release();
        if (errOut) *errOut = L"PutInstance failed " + HresultString(hr);
        return false;
    }

    // Verify ActiveStore instance exists (same class Get-NetQosPolicy reads)
    IWbemClassObject* check = nullptr;
    hr = svc->GetObject(_bstr_t(NetQosInstancePath(name).c_str()), 0, nullptr, &check, nullptr);
    if (FAILED(hr) || !check) {
        svc->Release();
        loc->Release();
        if (errOut) *errOut = L"Policy created but GetObject verify failed " + HresultString(hr);
        return false;
    }
    check->Release();
    svc->Release();
    loc->Release();
    return true;
}

bool NetQosRemoveViaWmi(const std::wstring& name) {
    ComInit com;
    if (!com.ok()) return false;

    IWbemLocator* loc = nullptr;
    IWbemServices* svc = nullptr;
    std::wstring err;
    if (!ConnectNetQosWmi(&loc, &svc, &err)) return false;

    bool ok = NetQosDeleteInstance(svc, name);
    svc->Release();
    loc->Release();
    return ok;
}

bool InstallNetQos(const std::wstring& name, const std::wstring& appPath, uint64_t rateBps,
                   std::wstring* usedMethod, std::wstring* errOut) {
    std::wstring err;
    if (NetQosInstallViaWmi(name, appPath, rateBps, &err)) {
        if (usedMethod)
            *usedMethod = L"MSFT_NetQosPolicySettingData (WMI/CIM, New-NetQosPolicy equivalent)";
        return true;
    }
    if (errOut) *errOut = err;
    return false;
}

void RemoveNetQos(const std::wstring& name) { NetQosRemoveViaWmi(name); }

void RunGpUpdateBestEffort() {
    wchar_t cmd[] = L"gpupdate.exe /Target:Computer /Force";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si,
                        &pi))
        return;
    WaitForSingleObject(pi.hProcess, 60000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

// ---------- Registry Policy-based QoS ----------

bool InstallRegistryQos(const std::wstring& name, const std::wstring& appPath, uint64_t rateBps,
                        std::wstring* errOut) {
    std::wstring keyPath = L"SOFTWARE\\Policies\\Microsoft\\Windows\\QoS\\";
    keyPath += name;

    HKEY key = nullptr;
    LONG rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, keyPath.c_str(), 0, nullptr, 0, KEY_SET_VALUE,
                              nullptr, &key, nullptr);
    if (rc != ERROR_SUCCESS) {
        if (errOut) *errOut = L"RegCreateKeyExW failed (need admin)";
        SetLastError(rc);
        return false;
    }

    auto setSz = [&](const wchar_t* valueName, const wchar_t* data) {
        return RegSetValueExW(key, valueName, 0, REG_SZ, reinterpret_cast<const BYTE*>(data),
                              static_cast<DWORD>((wcslen(data) + 1) * sizeof(wchar_t))) ==
               ERROR_SUCCESS;
    };
    auto setDw = [&](const wchar_t* valueName, DWORD data) {
        return RegSetValueExW(key, valueName, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&data),
                              sizeof(data)) == ERROR_SUCCESS;
    };

    DWORD throttleKbps = static_cast<DWORD>((rateBps + 999) / 1000);
    if (throttleKbps < 1) throttleKbps = 1;

    bool ok = setSz(L"Version", L"1.0") && setSz(L"Application Name", appPath.c_str()) &&
              setSz(L"Protocol", L"*") && setSz(L"Local Port", L"*") && setSz(L"Remote Port", L"*") &&
              setSz(L"Local IP", L"*") && setSz(L"Local IP Prefix Length", L"*") &&
              setSz(L"Remote IP", L"*") && setSz(L"Remote IP Prefix Length", L"*") &&
              setSz(L"DSCP Value", L"*") && setDw(L"Throttle Rate", throttleKbps);

    RegCloseKey(key);
    if (!ok) {
        if (errOut) *errOut = L"RegSetValueExW failed";
        return false;
    }

    RunGpUpdateBestEffort();
    return true;
}

bool RemoveRegistryQos(const std::wstring& name) {
    std::wstring keyPath = L"SOFTWARE\\Policies\\Microsoft\\Windows\\QoS\\";
    keyPath += name;
    LONG rc = RegDeleteTreeW(HKEY_LOCAL_MACHINE, keyPath.c_str());
    return rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND;
}

// ---------- Traffic Control (dynamic traffic.dll) ----------

// Avoid linking traffic.lib: declare signatures locally (must match traffic.h)
typedef ULONG(WINAPI* PFN_TcRegisterClient)(ULONG, HANDLE, PTCI_CLIENT_FUNC_LIST, PHANDLE);
typedef ULONG(WINAPI* PFN_TcDeregisterClient)(HANDLE);
typedef ULONG(WINAPI* PFN_TcEnumerateInterfaces)(HANDLE, PULONG, PTC_IFC_DESCRIPTOR);
typedef ULONG(WINAPI* PFN_TcOpenInterfaceW)(LPWSTR, HANDLE, HANDLE, PHANDLE);
typedef ULONG(WINAPI* PFN_TcCloseInterface)(HANDLE);
typedef ULONG(WINAPI* PFN_TcAddFlow)(HANDLE, HANDLE, ULONG, PTC_GEN_FLOW, PHANDLE);
typedef ULONG(WINAPI* PFN_TcDeleteFlow)(HANDLE);
typedef ULONG(WINAPI* PFN_TcAddFilter)(HANDLE, PTC_GEN_FILTER, PHANDLE);
typedef ULONG(WINAPI* PFN_TcDeleteFilter)(HANDLE);

struct TcApi {
    HMODULE mod = nullptr;
    PFN_TcRegisterClient RegisterClient = nullptr;
    PFN_TcDeregisterClient DeregisterClient = nullptr;
    PFN_TcEnumerateInterfaces EnumerateInterfaces = nullptr;
    PFN_TcOpenInterfaceW OpenInterfaceW = nullptr;
    PFN_TcCloseInterface CloseInterface = nullptr;
    PFN_TcAddFlow AddFlow = nullptr;
    PFN_TcDeleteFlow DeleteFlow = nullptr;
    PFN_TcAddFilter AddFilter = nullptr;
    PFN_TcDeleteFilter DeleteFilter = nullptr;

    bool load() {
        mod = LoadLibraryW(L"traffic.dll");
        if (!mod) return false;
        RegisterClient = reinterpret_cast<PFN_TcRegisterClient>(GetProcAddress(mod, "TcRegisterClient"));
        DeregisterClient =
            reinterpret_cast<PFN_TcDeregisterClient>(GetProcAddress(mod, "TcDeregisterClient"));
        EnumerateInterfaces = reinterpret_cast<PFN_TcEnumerateInterfaces>(
            GetProcAddress(mod, "TcEnumerateInterfaces"));
        OpenInterfaceW =
            reinterpret_cast<PFN_TcOpenInterfaceW>(GetProcAddress(mod, "TcOpenInterfaceW"));
        CloseInterface =
            reinterpret_cast<PFN_TcCloseInterface>(GetProcAddress(mod, "TcCloseInterface"));
        AddFlow = reinterpret_cast<PFN_TcAddFlow>(GetProcAddress(mod, "TcAddFlow"));
        DeleteFlow = reinterpret_cast<PFN_TcDeleteFlow>(GetProcAddress(mod, "TcDeleteFlow"));
        AddFilter = reinterpret_cast<PFN_TcAddFilter>(GetProcAddress(mod, "TcAddFilter"));
        DeleteFilter = reinterpret_cast<PFN_TcDeleteFilter>(GetProcAddress(mod, "TcDeleteFilter"));
        return RegisterClient && DeregisterClient && EnumerateInterfaces && OpenInterfaceW &&
               CloseInterface && AddFlow && DeleteFlow && AddFilter && DeleteFilter;
    }
    void unload() {
        if (mod) {
            FreeLibrary(mod);
            mod = nullptr;
        }
    }
};

struct TcEndpoint {
    ULONG remoteAddr = 0;
    USHORT remotePort = 0;
    UCHAR proto = IPPROTO_TCP;
};

struct TcRuntime {
    TcApi api;
    HANDLE client = nullptr;
    std::vector<HANDLE> ifaces;
    std::vector<HANDLE> flows;
    std::vector<HANDLE> filters;
    std::set<DWORD> pids;
    uint64_t rateBps = 0;
};

TcRuntime g_tc;

VOID CALLBACK TcNotifyStub(HANDLE, HANDLE, ULONG, HANDLE, ULONG, PVOID) {}

std::vector<TcEndpoint> EnumEndpointsForPids(const std::set<DWORD>& pids) {
    std::vector<TcEndpoint> out;
    if (pids.empty()) return out;

    ULONG size = 0;
    GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
    std::vector<char> buf(size ? size : 1);
    if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) ==
        NO_ERROR) {
        auto* table = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
        for (DWORD i = 0; i < table->dwNumEntries; ++i) {
            auto& r = table->table[i];
            if (pids.find(r.dwOwningPid) == pids.end()) continue;
            if (r.dwRemoteAddr == 0 || r.dwRemoteAddr == 0x0100007F) continue;
            TcEndpoint e;
            e.remoteAddr = r.dwRemoteAddr;
            e.remotePort = static_cast<USHORT>(ntohs(static_cast<u_short>(r.dwRemotePort)));
            e.proto = IPPROTO_TCP;
            out.push_back(e);
        }
    }

    std::sort(out.begin(), out.end(), [](const TcEndpoint& a, const TcEndpoint& b) {
        if (a.remoteAddr != b.remoteAddr) return a.remoteAddr < b.remoteAddr;
        if (a.remotePort != b.remotePort) return a.remotePort < b.remotePort;
        return a.proto < b.proto;
    });
    out.erase(std::unique(out.begin(), out.end(),
                          [](const TcEndpoint& a, const TcEndpoint& b) {
                              return a.remoteAddr == b.remoteAddr && a.remotePort == b.remotePort &&
                                     a.proto == b.proto;
                          }),
              out.end());
    return out;
}

void TcCleanupAll() {
    if (!g_tc.api.mod) return;
    for (HANDLE f : g_tc.filters) {
        if (f) g_tc.api.DeleteFilter(f);
    }
    g_tc.filters.clear();
    for (HANDLE f : g_tc.flows) {
        if (f) g_tc.api.DeleteFlow(f);
    }
    g_tc.flows.clear();
    for (HANDLE i : g_tc.ifaces) {
        if (i) g_tc.api.CloseInterface(i);
    }
    g_tc.ifaces.clear();
    if (g_tc.client) {
        g_tc.api.DeregisterClient(g_tc.client);
        g_tc.client = nullptr;
    }
    g_tc.api.unload();
}

bool TcApplyEndpoints(const std::vector<TcEndpoint>& eps) {
    for (HANDLE f : g_tc.filters) {
        if (f) g_tc.api.DeleteFilter(f);
    }
    g_tc.filters.clear();
    for (HANDLE f : g_tc.flows) {
        if (f) g_tc.api.DeleteFlow(f);
    }
    g_tc.flows.clear();

    if (g_tc.ifaces.empty()) return false;

    ULONG tokenRate = static_cast<ULONG>((g_tc.rateBps / 8) > 0 ? (g_tc.rateBps / 8) : 1);
    ULONG bucket = tokenRate * 2;
    if (bucket < 512) bucket = 512;

    // PTC_GEN_FLOW = FLOWSPEC Sending + FLOWSPEC Receiving + ULONG TcObjectsLength [+ objects]
    std::vector<BYTE> flowBuf(sizeof(FLOWSPEC) * 2 + sizeof(ULONG), 0);
    auto* sending = reinterpret_cast<FLOWSPEC*>(flowBuf.data());
    auto* receiving = reinterpret_cast<FLOWSPEC*>(flowBuf.data() + sizeof(FLOWSPEC));
    auto* objsLen = reinterpret_cast<ULONG*>(flowBuf.data() + sizeof(FLOWSPEC) * 2);

    sending->TokenRate = tokenRate;
    sending->TokenBucketSize = bucket;
    sending->PeakBandwidth = tokenRate;
    sending->Latency = QOS_NOT_SPECIFIED;
    sending->DelayVariation = QOS_NOT_SPECIFIED;
    sending->ServiceType = SERVICETYPE_BESTEFFORT;
    sending->MaxSduSize = QOS_NOT_SPECIFIED;
    sending->MinimumPolicedSize = 0;
    *receiving = *sending;
    *objsLen = 0;

    bool any = false;
    for (HANDLE iface : g_tc.ifaces) {
        HANDLE flowH = nullptr;
        ULONG st = g_tc.api.AddFlow(iface, nullptr, 0, reinterpret_cast<PTC_GEN_FLOW>(flowBuf.data()),
                                    &flowH);
        if (st != NO_ERROR || !flowH) continue;
        g_tc.flows.push_back(flowH);

        for (const auto& ep : eps) {
            IP_PATTERN pattern{};
            IP_PATTERN mask{};
            ZeroMemory(&pattern, sizeof(pattern));
            ZeroMemory(&mask, sizeof(mask));
            pattern.DstAddr = ep.remoteAddr;
            pattern.S_un.S_un_ports.s_dstport = htons(ep.remotePort);
            pattern.ProtocolId = ep.proto;
            mask.DstAddr = 0xFFFFFFFF;
            mask.S_un.S_un_ports.s_dstport = 0xFFFF;
            mask.ProtocolId = 0xFF;

            TC_GEN_FILTER filt{};
            filt.AddressType = NDIS_PROTOCOL_ID_TCP_IP;
            filt.PatternSize = sizeof(IP_PATTERN);
            filt.Pattern = &pattern;
            filt.Mask = &mask;

            HANDLE filtH = nullptr;
            st = g_tc.api.AddFilter(flowH, &filt, &filtH);
            if (st == NO_ERROR && filtH) {
                g_tc.filters.push_back(filtH);
                any = true;
            }
        }
    }
    return any || eps.empty();
}

bool InstallTc(const std::set<DWORD>& pids, uint64_t rateBps, std::wstring* errOut) {
    if (pids.empty()) {
        if (errOut) *errOut = L"TC backend requires a running process pid";
        return false;
    }
    TcCleanupAll();
    if (!g_tc.api.load()) {
        if (errOut) *errOut = L"LoadLibrary(traffic.dll) failed";
        return false;
    }

    TCI_CLIENT_FUNC_LIST fl{};
    fl.ClNotifyHandler = TcNotifyStub;
    ULONG st = g_tc.api.RegisterClient(CURRENT_TCI_VERSION, nullptr, &fl, &g_tc.client);
    if (st != NO_ERROR || !g_tc.client) {
        if (errOut) *errOut = L"TcRegisterClient failed";
        TcCleanupAll();
        return false;
    }

    ULONG bufSize = 0;
    g_tc.api.EnumerateInterfaces(g_tc.client, &bufSize, nullptr);
    if (bufSize == 0) {
        if (errOut) *errOut = L"TcEnumerateInterfaces returned empty";
        TcCleanupAll();
        return false;
    }
    std::vector<BYTE> buf(bufSize);
    st = g_tc.api.EnumerateInterfaces(g_tc.client, &bufSize,
                                      reinterpret_cast<PTC_IFC_DESCRIPTOR>(buf.data()));
    if (st != NO_ERROR) {
        if (errOut) *errOut = L"TcEnumerateInterfaces failed";
        TcCleanupAll();
        return false;
    }

    BYTE* p = buf.data();
    BYTE* end = buf.data() + bufSize;
    while (p + sizeof(ULONG) <= end) {
        auto* desc = reinterpret_cast<TC_IFC_DESCRIPTOR*>(p);
        if (desc->Length == 0 || p + desc->Length > end) break;
        if (desc->pInterfaceName) {
            HANDLE ih = nullptr;
            if (g_tc.api.OpenInterfaceW(desc->pInterfaceName, g_tc.client, nullptr, &ih) == NO_ERROR &&
                ih) {
                g_tc.ifaces.push_back(ih);
            }
        }
        p += desc->Length;
    }

    if (g_tc.ifaces.empty()) {
        if (errOut) *errOut = L"No TC interfaces opened";
        TcCleanupAll();
        return false;
    }

    g_tc.pids = pids;
    g_tc.rateBps = rateBps;
    auto eps = EnumEndpointsForPids(pids);
    TcApplyEndpoints(eps);
    wprintf(L"[*] TC: interfaces=%zu endpoints=%zu pids=%zu tokenRate=%llu B/s\n", g_tc.ifaces.size(),
            eps.size(), pids.size(), static_cast<unsigned long long>(rateBps / 8));
    return true;
}

void TcPollRefresh() {
    if (!g_tc.client) return;
    auto eps = EnumEndpointsForPids(g_tc.pids);
    TcApplyEndpoints(eps);
}

// ---------- Install / Cleanup ----------

const wchar_t* BackendName(Backend b) {
    switch (b) {
    case Backend::NetQos: return L"netqos";
    case Backend::Registry: return L"registry";
    case Backend::Tc: return L"tc";
    default: return L"auto";
    }
}

DWORD ResolvePidFromExe(const std::wstring& app) {
    DWORD pid = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{sizeof(pe)};
    if (Process32FirstW(snap, &pe)) {
        do {
            std::wstring img = GetProcessImagePath(pe.th32ProcessID);
            if (!img.empty() && ToLower(NormalizePath(img)) == ToLower(app)) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

struct ResolvedTarget {
    DWORD pid = 0;
    std::wstring app;
};

std::wstring TrimWs(const std::wstring& s) {
    size_t b = 0;
    while (b < s.size() && (s[b] == L' ' || s[b] == L'\t')) ++b;
    size_t e = s.size();
    while (e > b && (s[e - 1] == L' ' || s[e - 1] == L'\t')) --e;
    return s.substr(b, e - b);
}

void SplitCsv(const std::wstring& raw, std::vector<std::wstring>* out) {
    out->clear();
    size_t start = 0;
    while (start <= raw.size()) {
        const size_t comma = raw.find(L',', start);
        const std::wstring part =
            TrimWs(comma == std::wstring::npos ? raw.substr(start) : raw.substr(start, comma - start));
        if (!part.empty()) out->push_back(part);
        if (comma == std::wstring::npos) break;
        start = comma + 1;
    }
}

bool ParsePidToken(const std::wstring& token, DWORD* outPid) {
    wchar_t* end = nullptr;
    const unsigned long v = wcstoul(token.c_str(), &end, 10);
    if (end == token.c_str() || *end != L'\0' || v == 0) return false;
    *outPid = static_cast<DWORD>(v);
    return true;
}

std::vector<ResolvedTarget> ResolveTargets(const Options& opt) {
    std::vector<ResolvedTarget> out;
    auto addUnique = [&](DWORD pid, std::wstring app) {
        app = NormalizePath(app);
        for (const auto& t : out) {
            if (ToLower(t.app) == ToLower(app)) return;
        }
        if (!FileExists(app)) {
            fwprintf(stderr, L"[*] Executable not found, skip: %s\n", app.c_str());
            return;
        }
        out.push_back(ResolvedTarget{pid, app});
    };

    for (DWORD pid : opt.pids) {
        std::wstring app = GetProcessImagePath(pid);
        if (app.empty()) {
            fwprintf(stderr, L"[*] Cannot resolve PID %lu, skip\n", pid);
            continue;
        }
        addUnique(pid, app);
    }
    for (const auto& exe : opt.exes) {
        addUnique(0, exe);
    }
    return out;
}

bool InstallOneApp(DWORD pid, const std::wstring& app, uint64_t rateBps, Backend backend,
                   std::wstring* detail) {
    std::wstring name = MakePolicyName(pid, app);

    auto tryNet = [&]() -> bool {
        std::wstring method, err;
        if (!InstallNetQos(name, app, rateBps, &method, &err)) {
            fwprintf(stderr, L"[*] netqos failed (%s): %s\n", app.c_str(), err.c_str());
            return false;
        }
        ActivePolicy p;
        p.kind = Backend::NetQos;
        p.name = name;
        p.appPath = app;
        p.pid = pid;
        p.rateBps = rateBps;
        g_policies.push_back(p);
        if (detail) *detail = method;
        return true;
    };
    auto tryReg = [&]() -> bool {
        std::wstring err;
        if (!InstallRegistryQos(name, app, rateBps, &err)) {
            fwprintf(stderr, L"[*] registry failed (%s): %s\n", app.c_str(), err.c_str());
            return false;
        }
        ActivePolicy p;
        p.kind = Backend::Registry;
        p.name = name;
        p.appPath = app;
        p.pid = pid;
        p.rateBps = rateBps;
        g_policies.push_back(p);
        if (detail) *detail = L"Policy-based QoS (registry)";
        return true;
    };

    switch (backend) {
    case Backend::NetQos: return tryNet();
    case Backend::Registry: return tryReg();
    case Backend::Tc: return false;  // handled by InstallPolicies
    case Backend::Auto:
    default:
        if (tryNet()) return true;
        if (tryReg()) return true;
        return false;
    }
}

bool InstallPolicies(Options& opt, std::wstring* detail) {
    auto targets = ResolveTargets(opt);
    if (targets.empty()) {
        fwprintf(stderr, L"[!] No valid targets\n");
        return false;
    }

    if (opt.backend == Backend::Tc) {
        std::set<DWORD> pids;
        for (const auto& t : targets) {
            DWORD pid = t.pid ? t.pid : ResolvePidFromExe(t.app);
            if (pid) pids.insert(pid);
        }
        std::wstring err;
        if (!InstallTc(pids, opt.rateBps, &err)) {
            fwprintf(stderr, L"[!] tc failed: %s\n", err.c_str());
            return false;
        }
        ActivePolicy p;
        p.kind = Backend::Tc;
        p.name = L"EDReject-TC";
        p.appPath = targets.front().app;
        p.pid = pids.empty() ? 0 : *pids.begin();
        p.rateBps = opt.rateBps;
        p.tcActive = true;
        g_policies.push_back(p);
        if (detail) *detail = L"Traffic Control (Tc*)";
        return true;
    }

    int ok = 0;
    std::wstring lastDetail;
    for (const auto& t : targets) {
        std::wstring d;
        if (InstallOneApp(t.pid, t.app, opt.rateBps, opt.backend, &d)) {
            ++ok;
            lastDetail = d;
            wprintf(L"[+] policy installed: %s\n", t.app.c_str());
        } else {
            fwprintf(stderr, L"[*] skip failed target: %s\n", t.app.c_str());
        }
    }

    if (ok == 0 && opt.backend == Backend::Auto) {
        std::set<DWORD> pids;
        for (const auto& t : targets) {
            DWORD pid = t.pid ? t.pid : ResolvePidFromExe(t.app);
            if (pid) pids.insert(pid);
        }
        std::wstring err;
        if (InstallTc(pids, opt.rateBps, &err)) {
            ActivePolicy p;
            p.kind = Backend::Tc;
            p.name = L"EDReject-TC";
            p.appPath = targets.front().app;
            p.pid = pids.empty() ? 0 : *pids.begin();
            p.rateBps = opt.rateBps;
            p.tcActive = true;
            g_policies.push_back(p);
            if (detail) *detail = L"Traffic Control (Tc*)";
            return true;
        }
        fwprintf(stderr, L"[!] All backends failed.\n");
        return false;
    }

    if (ok == 0) {
        fwprintf(stderr, L"[!] No policy installed\n");
        return false;
    }
    if (detail) *detail = lastDetail;
    return true;
}

void CleanupPolicy() {
    bool expected = false;
    if (!g_cleaned.compare_exchange_strong(expected, true)) return;

    wprintf(L"\n[*] Cleaning up %zu polic(y/ies)...\n", g_policies.size());
    bool didTc = false;
    for (const auto& p : g_policies) {
        wprintf(L"[*] Removing %s / %s\n", BackendName(p.kind), p.name.c_str());
        switch (p.kind) {
        case Backend::NetQos:
            RemoveNetQos(p.name);
            break;
        case Backend::Registry:
            RemoveRegistryQos(p.name);
            break;
        case Backend::Tc:
            if (!didTc) {
                TcCleanupAll();
                didTc = true;
            }
            break;
        default:
            RemoveNetQos(p.name);
            RemoveRegistryQos(p.name);
            break;
        }
    }
    if (!didTc) {
        // nothing
    }
    g_policies.clear();
    wprintf(L"[*] Done.\n");
}

BOOL WINAPI ConsoleHandler(DWORD type) {
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT || type == CTRL_CLOSE_EVENT ||
        type == CTRL_LOGOFF_EVENT || type == CTRL_SHUTDOWN_EVENT) {
        g_running = false;
        CleanupPolicy();
        return TRUE;
    }
    return FALSE;
}

void Usage() {
    wprintf(L"EDReject - QoS throttle for a process (near-disconnect)\n\n");
    wprintf(L"Usage:\n");
    wprintf(L"  qos_policy --pid <pid>[,pid...]  [--rate <bits/s>] [--backend auto|netqos|registry|tc]\n");
    wprintf(L"  qos_policy --exe <path>[,path...] [--rate <bits/s>] [--backend auto|netqos|registry|tc]\n");
    wprintf(L"  qos_policy --pid 100,200 --exe C:\\a.exe\n\n");
    wprintf(L"Defaults: --rate %llu (8 Kbps), --backend auto\n",
            static_cast<unsigned long long>(kDefaultRateBps));
    wprintf(L"Requires Administrator. Runs until Ctrl+C; then removes the policy.\n");
    wprintf(L"Comma-separated multi values; --pid/--exe may be combined.\n");
    wprintf(L"Backend priority (auto): NetQos WMI/CIM -> registry QoS -> Traffic Control\n");
}

bool ParseArgs(int argc, wchar_t** argv, Options& opt) {
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        auto need = [&](const wchar_t* name) -> const wchar_t* {
            if (i + 1 >= argc) {
                fwprintf(stderr, L"[!] Missing value for %s\n", name);
                return nullptr;
            }
            return argv[++i];
        };
        if (a == L"--pid" || a == L"-p") {
            const wchar_t* v = need(L"--pid");
            if (!v) return false;
            std::vector<std::wstring> parts;
            SplitCsv(v, &parts);
            if (parts.empty()) {
                fwprintf(stderr, L"[!] Empty --pid value\n");
                return false;
            }
            for (const auto& p : parts) {
                DWORD pid = 0;
                if (!ParsePidToken(p, &pid)) {
                    fwprintf(stderr, L"[*] Invalid pid, skip: %s\n", p.c_str());
                    continue;
                }
                opt.pids.push_back(pid);
            }
        } else if (a == L"--exe" || a == L"-e") {
            const wchar_t* v = need(L"--exe");
            if (!v) return false;
            std::vector<std::wstring> parts;
            SplitCsv(v, &parts);
            if (parts.empty()) {
                fwprintf(stderr, L"[!] Empty --exe value\n");
                return false;
            }
            for (const auto& p : parts) opt.exes.push_back(p);
        } else if (a == L"--rate" || a == L"-r") {
            const wchar_t* v = need(L"--rate");
            if (!v) return false;
            opt.rateBps = _wtoi64(v);
            if (opt.rateBps == 0) opt.rateBps = 1;
        } else if (a == L"--backend" || a == L"-b") {
            const wchar_t* v = need(L"--backend");
            if (!v) return false;
            std::wstring b = ToLower(v);
            if (b == L"auto") opt.backend = Backend::Auto;
            else if (b == L"netqos") opt.backend = Backend::NetQos;
            else if (b == L"registry") opt.backend = Backend::Registry;
            else if (b == L"tc") opt.backend = Backend::Tc;
            else {
                fwprintf(stderr, L"[!] Unknown backend: %s\n", v);
                return false;
            }
        } else if (a == L"--help" || a == L"-h" || a == L"/?") {
            Usage();
            return false;
        } else {
            fwprintf(stderr, L"[!] Unknown arg: %s\n", a.c_str());
            Usage();
            return false;
        }
    }
    if (opt.pids.empty() && opt.exes.empty()) {
        Usage();
        return false;
    }
    return true;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    Options opt;
    if (!ParseArgs(argc, argv, opt)) return 2;

    if (!IsElevated()) {
        fwprintf(stderr, L"[!] Please run as Administrator.\n");
        return 1;
    }

    SetConsoleCtrlHandler(ConsoleHandler, TRUE);

    std::wstring detail;
    if (!InstallPolicies(opt, &detail)) return 1;

    wprintf(L"[+] Throttling active (%zu policy/policies)\n", g_policies.size());
    for (const auto& p : g_policies) {
        wprintf(L"    backend : %s (%s)\n", BackendName(p.kind),
                p.kind == Backend::Tc ? detail.c_str() : (p.kind == Backend::NetQos ? detail.c_str() : L""));
        wprintf(L"    policy  : %s\n", p.name.c_str());
        wprintf(L"    app     : %s\n", p.appPath.c_str());
        if (p.pid) wprintf(L"    pid     : %lu\n", p.pid);
    }
    wprintf(L"    rate    : %llu bit/s (%.2f KB/s)\n",
            static_cast<unsigned long long>(opt.rateBps),
            opt.rateBps / 8.0 / 1024.0);
    wprintf(L"    Press Ctrl+C to stop and restore.\n");

    const bool anyTc = std::any_of(g_policies.begin(), g_policies.end(),
                                   [](const ActivePolicy& p) { return p.kind == Backend::Tc; });
    while (g_running) {
        if (anyTc) TcPollRefresh();
        Sleep(anyTc ? kTcPollMs : 500);
    }

    CleanupPolicy();
    return 0;
}
