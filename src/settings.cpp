#include "settings.h"

static const std::wstring& IniPath() {
    static std::wstring p;
    if (p.empty()) {
        wchar_t b[MAX_PATH * 2];
        DWORD n = GetModuleFileNameW(nullptr, b, MAX_PATH * 2);
        p.assign(b, n);
        size_t s = p.find_last_of(L"\\/");
        p = (s == std::wstring::npos ? L"" : p.substr(0, s + 1)) + L"winuser-auditor.ini";
    }
    return p;
}

int IniGetInt(const wchar_t* section, const wchar_t* key, int def) {
    return (int)GetPrivateProfileIntW(section, key, (UINT)def, IniPath().c_str());
}

std::wstring IniGetStr(const wchar_t* section, const wchar_t* key) {
    std::wstring buf(8192, L'\0');
    DWORD n = GetPrivateProfileStringW(section, key, L"", &buf[0], (DWORD)buf.size(), IniPath().c_str());
    buf.resize(n);
    return buf;
}

bool IniSetStr(const wchar_t* section, const wchar_t* key, const wchar_t* value) {
    return WritePrivateProfileStringW(section, key, value, IniPath().c_str()) != FALSE;
}

bool RectVisible(const RECT& r) {
    return MonitorFromRect(&r, MONITOR_DEFAULTTONULL) != nullptr;
}

void IniBatch::Add(const wchar_t* key, int value) {
    data += key;
    data += L'=';
    data += std::to_wstring(value);
    data += L'\0';
}

void IniBatch::Commit(const wchar_t* section) {
    data += L'\0';
    WritePrivateProfileSectionW(section, data.c_str(), IniPath().c_str());  // ошибки (нет прав на папку) игнорируем
}
