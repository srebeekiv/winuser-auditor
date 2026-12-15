#include "hide.h"

#include <cwchar>

static const wchar_t* kUserListKey =
    L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\SpecialAccounts\\UserList";

// 64-битный вид первым: его читает LogonUI на x64; 32-битный — на случай, если значение
// оставила старая 32-битная утилита. На 32-битной Windows флаги WOW64 игнорируются.
static const DWORD kViews[] = { KEY_WOW64_64KEY, KEY_WOW64_32KEY };

static HKEY OpenView(DWORD access, DWORD view, bool create) {
    HKEY k = nullptr;
    LONG r = create
        ? RegCreateKeyExW(HKEY_LOCAL_MACHINE, kUserListKey, 0, nullptr, REG_OPTION_NON_VOLATILE,
                          access | view, nullptr, &k, nullptr)
        : RegOpenKeyExW(HKEY_LOCAL_MACHINE, kUserListKey, 0, access | view, &k);
    return r == ERROR_SUCCESS ? k : nullptr;
}

HideVal QueryHideValue(const std::wstring& user) {
    if (user.empty()) return HV_NONE;
    for (size_t i = 0; i < sizeof(kViews) / sizeof(kViews[0]); ++i) {
        HKEY k = OpenView(KEY_READ, kViews[i], false);
        if (!k) continue;
        DWORD v = 1, cb = sizeof(v), type = 0;
        LONG r = RegQueryValueExW(k, user.c_str(), nullptr, &type, reinterpret_cast<BYTE*>(&v), &cb);
        RegCloseKey(k);
        if (r == ERROR_SUCCESS) {
            if (type != REG_DWORD || cb != sizeof(v)) return HV_OTHER;
            return v == 0 ? HV_ZERO : v == 1 ? HV_ONE : HV_OTHER;
        }
        if (r != ERROR_FILE_NOT_FOUND) return HV_NONE;   // нет доступа/ключ испорчен — не гадаем
    }
    return HV_NONE;                                        // значения нет — учётка видна
}

static bool WriteValue(const std::wstring& user, DWORD data, DWORD& err) {
    bool okAny = false;
    DWORD last = ERROR_SUCCESS;
    for (size_t i = 0; i < sizeof(kViews) / sizeof(kViews[0]); ++i) {
        HKEY k = OpenView(KEY_SET_VALUE, kViews[i], true);
        if (!k) { last = ERROR_ACCESS_DENIED; continue; }
        LONG r = RegSetValueExW(k, user.c_str(), 0, REG_DWORD,
                               reinterpret_cast<const BYTE*>(&data), sizeof(data));
        RegCloseKey(k);
        if (r == ERROR_SUCCESS) okAny = true; else last = static_cast<DWORD>(r);
    }
    if (!okAny) err = last;
    return okAny;
}

bool SetHideHidden(const std::wstring& user, DWORD& err) { return WriteValue(user, 0, err); }

bool ClearHideValue(const std::wstring& user, DWORD& err) {
    bool failed = false;
    DWORD last = ERROR_SUCCESS;
    for (size_t i = 0; i < sizeof(kViews) / sizeof(kViews[0]); ++i) {
        HKEY k = OpenView(KEY_SET_VALUE, kViews[i], false);
        if (!k) continue;                                  // ключа нет — значит и значения нет
        LONG r = RegDeleteValueW(k, user.c_str());
        RegCloseKey(k);
        if (r != ERROR_SUCCESS && r != ERROR_FILE_NOT_FOUND) { failed = true; last = static_cast<DWORD>(r); }
    }
    if (failed) { err = last; return false; }
    return true;
}

bool MoveHideValue(const std::wstring& from, const std::wstring& to, DWORD& err) {
    HideVal v = QueryHideValue(from);
    if (v != HV_ZERO && v != HV_ONE) return true;          // переносить нечего
    if (!WriteValue(to, v == HV_ZERO ? 0 : 1, err)) return false;
    return ClearHideValue(from, err);
}

std::vector<std::wstring> HiddenAccounts() {
    std::vector<std::wstring> out;
    for (size_t i = 0; i < sizeof(kViews) / sizeof(kViews[0]); ++i) {
        HKEY k = OpenView(KEY_READ, kViews[i], false);
        if (!k) continue;
        wchar_t name[256] = L"";
        DWORD type = 0;
        for (DWORD idx = 0;; ++idx) {
            DWORD cn = sizeof(name) / sizeof(name[0]), cb = sizeof(DWORD);
            DWORD data = 1;
            LONG r = RegEnumValueW(k, idx, name, &cn, nullptr, &type,
                                   reinterpret_cast<BYTE*>(&data), &cb);
            if (r == ERROR_NO_MORE_ITEMS) break;
            if (r != ERROR_SUCCESS || type != REG_DWORD || cb != sizeof(data) || data != 0 || !name[0]) continue;
            bool known = false;
            for (size_t j = 0; j < out.size(); ++j)
                if (!_wcsicmp(out[j].c_str(), name)) { known = true; break; }
            if (!known) out.push_back(name);
        }
        RegCloseKey(k);
    }
    return out;
}
