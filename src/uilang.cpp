#include "uilang.h"

#include <string>
#include <vector>

#include "settings.h"

static const wchar_t* kKey = L"Control Panel\\Desktop";
static const wchar_t* kVal = L"PreferredUILanguages";
static const wchar_t* kSec = L"uilang";

static bool g_pending = false;        // подмена действует в этом процессе
static bool g_had = false;            // прежнее значение существовало
static DWORD g_type = REG_MULTI_SZ;
static std::vector<BYTE> g_prev;

static std::wstring ToHex(const std::vector<BYTE>& v) {
    static const wchar_t d[] = L"0123456789abcdef";
    std::wstring s;
    for (size_t i = 0; i < v.size(); ++i) { s += d[v[i] >> 4]; s += d[v[i] & 15]; }
    return s;
}

static int HexVal(wchar_t c) {
    if (c >= L'0' && c <= L'9') return c - L'0';
    if (c >= L'a' && c <= L'f') return c - L'a' + 10;
    return -1;
}

static bool FromHex(const std::wstring& s, std::vector<BYTE>& out) {
    out.clear();
    if (s.size() & 1) return false;
    for (size_t i = 0; i < s.size(); i += 2) {
        int a = HexVal(s[i]), b = HexVal(s[i + 1]);
        if (a < 0 || b < 0) return false;
        out.push_back((BYTE)(a * 16 + b));
    }
    return true;
}

static void ClearMarker() {
    IniSetStr(kSec, L"pending", nullptr);
    IniSetStr(kSec, L"prev_exists", nullptr);
    IniSetStr(kSec, L"prev_type", nullptr);
    IniSetStr(kSec, L"prev_hex", nullptr);
}

static void WriteBack(bool had, DWORD type, const std::vector<BYTE>& data) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kKey, 0, KEY_SET_VALUE, &k) != ERROR_SUCCESS) return;
    if (had) RegSetValueExW(k, kVal, 0, type, data.empty() ? nullptr : &data[0], (DWORD)data.size());
    else RegDeleteValueW(k, kVal);
    RegCloseKey(k);
}

bool UiLangOverride(const wchar_t* lang, DWORD& err) {
    err = 0;
    if (g_pending) return true;   // прежнее значение уже сохранено, не затираем его английским
    HKEY k = nullptr;
    LONG r = RegOpenKeyExW(HKEY_CURRENT_USER, kKey, 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &k);
    if (r != ERROR_SUCCESS) { err = (DWORD)r; return false; }
    DWORD type = 0, size = 0;
    LONG q = RegQueryValueExW(k, kVal, nullptr, &type, nullptr, &size);
    std::vector<BYTE> prev;
    const bool had = (q == ERROR_SUCCESS);
    if (had) {
        prev.resize(size);
        if (size) q = RegQueryValueExW(k, kVal, nullptr, &type, &prev[0], &size);
        if (q != ERROR_SUCCESS) { RegCloseKey(k); err = (DWORD)q; return false; }
        prev.resize(size);
    } else if (q != ERROR_FILE_NOT_FOUND) {
        RegCloseKey(k);
        err = (DWORD)q;
        return false;
    }
    // сначала запоминаем (в ини — на случай аварийного выхода), потом меняем
    g_had = had; g_type = had ? type : REG_MULTI_SZ; g_prev = prev;
    IniSetStr(kSec, L"prev_exists", had ? L"1" : L"0");
    IniSetStr(kSec, L"prev_type", std::to_wstring((unsigned long)g_type).c_str());
    IniSetStr(kSec, L"prev_hex", ToHex(prev).c_str());
    IniSetStr(kSec, L"pending", L"1");

    std::wstring v = lang;
    v += L'\0';
    v += L'\0';   // REG_MULTI_SZ: список заканчивается пустой строкой
    r = RegSetValueExW(k, kVal, 0, REG_MULTI_SZ, reinterpret_cast<const BYTE*>(v.c_str()),
                       (DWORD)(v.size() * sizeof(wchar_t)));
    RegCloseKey(k);
    if (r != ERROR_SUCCESS) { ClearMarker(); err = (DWORD)r; return false; }
    g_pending = true;
    return true;
}

void UiLangRestore() {
    if (!g_pending) return;
    WriteBack(g_had, g_type, g_prev);
    g_pending = false;
    g_prev.clear();
    ClearMarker();
}

void UiLangRecover() {
    if (g_pending || IniGetInt(kSec, L"pending", 0) != 1) return;
    std::vector<BYTE> data;
    const bool had = IniGetInt(kSec, L"prev_exists", 0) == 1;
    const DWORD type = (DWORD)IniGetInt(kSec, L"prev_type", (int)REG_MULTI_SZ);
    if (had && !FromHex(IniGetStr(kSec, L"prev_hex"), data)) { ClearMarker(); return; }
    WriteBack(had, type, data);
    ClearMarker();
}
