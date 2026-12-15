#include "autologon.h"
#include <cwchar>

#ifndef ERROR_LOGON_TYPE
#define ERROR_LOGON_TYPE 1385L   // «запрошенный тип входа недопустим на этом компьютере»
#endif

static const wchar_t* kWinlogon = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";

static std::wstring ReadStr(HKEY k, const wchar_t* value, bool* present = nullptr) {
    wchar_t buf[512] = L"";
    DWORD cb = sizeof(buf), type = 0;
    LONG r = RegQueryValueExW(k, value, nullptr, &type, reinterpret_cast<BYTE*>(buf), &cb);
    if (present) *present = (r == ERROR_SUCCESS);
    if (r != ERROR_SUCCESS || !buf[0]) return L"";
    if (type == REG_DWORD) {                          // некоторые утилиты пишут числом
        DWORD v = 0;
        cb = sizeof(v);
        if (RegQueryValueExW(k, value, nullptr, &type, reinterpret_cast<BYTE*>(&v), &cb) == ERROR_SUCCESS)
            return std::wstring(1, static_cast<wchar_t>(L'0' + (v ? 1 : 0)));
        return L"";
    }
    if (type != REG_SZ && type != REG_EXPAND_SZ) return L"";
    buf[(sizeof(buf) / sizeof(buf[0])) - 1] = L'\0';
    return buf;
}

static HKEY OpenWrite() {
    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kWinlogon, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS)
        return k;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, kWinlogon, 0, nullptr, REG_OPTION_NON_VOLATILE,
                        KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &k, nullptr) == ERROR_SUCCESS)
        return k;
    return nullptr;
}

static bool WriteStr(HKEY k, const wchar_t* value, const wchar_t* data) {
    return RegSetValueExW(k, value, 0, REG_SZ, reinterpret_cast<const BYTE*>(data),
                          static_cast<DWORD>((lstrlenW(data) + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
}

AutoLogonState QueryAutoLogon() {
    AutoLogonState r;
    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kWinlogon, 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return r;
    r.readable = true;
    std::wstring aal = ReadStr(k, L"AutoAdminLogon");
    r.enabled = !aal.empty() && aal[0] == L'1';
    r.user = ReadStr(k, L"DefaultUserName");
    r.domain = ReadStr(k, L"DefaultDomainName");
    bool pwPresent = false;
    std::wstring pw = ReadStr(k, L"DefaultPassword", &pwPresent);
    r.plainPassword = pwPresent && !pw.empty();
    r.lsaSecret = r.enabled && !r.plainPassword;      // Sysinternals Autologon прячет секрет в LSA
    RegCloseKey(k);
    return r;
}

static bool TryLogon(const std::wstring& user, const std::wstring& domain, const std::wstring& pwd,
                     DWORD type, DWORD& err) {
    HANDLE tok = nullptr;
    if (LogonUserW(user.c_str(), domain.c_str(), pwd.c_str(), type, LOGON32_PROVIDER_DEFAULT, &tok)) {
        if (tok) CloseHandle(tok);
        err = 0;
        return true;
    }
    err = GetLastError();
    return false;
}

bool VerifyLogon(const std::wstring& user, const std::wstring& domain, const std::wstring& pwd, DWORD& err) {
    std::wstring dom = domain.empty() ? L"." : domain;
    if (TryLogon(user, dom, pwd, LOGON32_LOGON_NETWORK, err)) return true;
    // 1385 = ERROR_LOGON_TYPE: тип входа учётке запрещён, о пароле это ничего не говорит
    if (err == ERROR_LOGON_TYPE) return TryLogon(user, dom, pwd, LOGON32_LOGON_INTERACTIVE, err);
    return false;
}

bool EnableAutoLogon(const std::wstring& user, const std::wstring& domain, const std::wstring& pwd, DWORD& err) {
    HKEY k = OpenWrite();
    if (!k) { err = ERROR_ACCESS_DENIED; return false; }
    bool ok = WriteStr(k, L"AutoAdminLogon", L"1") && WriteStr(k, L"DefaultUserName", user.c_str())
              && WriteStr(k, L"DefaultPassword", pwd.c_str());
    if (ok && !domain.empty()) ok = WriteStr(k, L"DefaultDomainName", domain.c_str());
    RegCloseKey(k);
    if (!ok) err = ERROR_REGISTRY_IO_FAILED;
    else err = ERROR_SUCCESS;
    return ok;
}

bool DisableAutoLogon(DWORD& err) {
    HKEY k = OpenWrite();
    if (!k) { err = ERROR_ACCESS_DENIED; return false; }
    bool ok = WriteStr(k, L"AutoAdminLogon", L"0");
    LONG d = RegDeleteValueW(k, L"DefaultPassword");
    if (d != ERROR_SUCCESS && d != ERROR_FILE_NOT_FOUND) ok = false;
    RegCloseKey(k);
    err = ok ? ERROR_SUCCESS : ERROR_REGISTRY_IO_FAILED;
    return ok;
}
