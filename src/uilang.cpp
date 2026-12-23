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

// ---------- однократный автозапуск: вернуть язык при следующем входе ----------
// Защита от обесточивания и убитого процесса: пока подмена действует, в HKCU\...\RunOnce лежит
// команда reg.exe, которая при следующем входе пользователя вернёт прежнее значение (или удалит
// наше). reg.exe — системная утилита без UAC, наш exe требует прав администратора и в RunOnce
// не годится. Запись удаляется вместе с подменой.
static const wchar_t* kRunOnceKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce";
static const wchar_t* kRunOnceName = L"WinUserAuditorRestoreLang";

static void RunOnceRemove() {
    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kRunOnceKey, 0, KEY_SET_VALUE, &k) != ERROR_SUCCESS) return;
    RegDeleteValueW(k, kRunOnceName);
    RegCloseKey(k);
}

static bool RunOnceAdd(bool had, DWORD type, const std::vector<BYTE>& data) {
    wchar_t wd[MAX_PATH];
    const UINT n = GetWindowsDirectoryW(wd, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return false;
    // настоящий путь: команду выполнит сам Windows, перенаправления WOW64 там нет
    const std::wstring reg = L"\"" + std::wstring(wd, n) + L"\\System32\\reg.exe\"";
    const std::wstring key = L"\"HKCU\\Control Panel\\Desktop\"";
    std::wstring cmd;
    if (!had) {
        cmd = reg + L" delete " + key + L" /v PreferredUILanguages /f";
    } else if (type == REG_MULTI_SZ || type == REG_SZ) {
        std::vector<std::wstring> tags;
        std::wstring cur;
        const wchar_t* p = reinterpret_cast<const wchar_t*>(data.empty() ? nullptr : &data[0]);
        const size_t cnt = data.size() / sizeof(wchar_t);
        for (size_t i = 0; i < cnt; ++i) {
            if (p[i]) cur += p[i];
            else { if (!cur.empty()) tags.push_back(cur); cur.clear(); if (type == REG_SZ) break; }
        }
        if (!cur.empty()) tags.push_back(cur);
        std::wstring joined;
        for (size_t i = 0; i < tags.size(); ++i) {
            if (i && type == REG_MULTI_SZ) joined += L"\\0";   // разделитель списка в reg.exe
            joined += tags[i];
            if (type == REG_SZ) break;
        }
        cmd = reg + L" add " + key + L" /v PreferredUILanguages /t " + (type == REG_SZ ? L"REG_SZ" : L"REG_MULTI_SZ") +
              L" /d \"" + joined + L"\" /f";
    } else {
        return false;   // нестандартный тип значения: надёжно записать его командой нельзя
    }
    HKEY k = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kRunOnceKey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &k, nullptr) != ERROR_SUCCESS)
        return false;
    const LONG r = RegSetValueExW(k, kRunOnceName, 0, REG_SZ, reinterpret_cast<const BYTE*>(cmd.c_str()),
                                  (DWORD)((cmd.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(k);
    return r == ERROR_SUCCESS;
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
    RunOnceAdd(had, g_type, prev);   // до самой подмены: если питание пропадёт после неё, вход вернёт язык

    std::wstring v = lang;
    v += L'\0';
    v += L'\0';   // REG_MULTI_SZ: список заканчивается пустой строкой
    r = RegSetValueExW(k, kVal, 0, REG_MULTI_SZ, reinterpret_cast<const BYTE*>(v.c_str()),
                       (DWORD)(v.size() * sizeof(wchar_t)));
    RegCloseKey(k);
    if (r != ERROR_SUCCESS) { RunOnceRemove(); ClearMarker(); err = (DWORD)r; return false; }
    g_pending = true;
    return true;
}

bool UiLangActive() { return g_pending; }

void UiLangRestore() {
    if (!g_pending) { RunOnceRemove(); return; }
    WriteBack(g_had, g_type, g_prev);
    RunOnceRemove();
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
    RunOnceRemove();
    ClearMarker();
}
