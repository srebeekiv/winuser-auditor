#include "wellknown.h"

#include "aliasnames.h"

#include <sddl.h>   // ConvertSidToStringSidW

#include <map>
#include <vector>

// Совпадение чисел в таблице с winnt.h — иначе Force EN покажет неверное имя.
static_assert(DOMAIN_ALIAS_RID_ADMINS == 0x220, "alias table drifted from winnt.h");
static_assert(DOMAIN_ALIAS_RID_USERS == 0x221, "alias table drifted from winnt.h");
static_assert(DOMAIN_ALIAS_RID_GUESTS == 0x222, "alias table drifted from winnt.h");
static_assert(DOMAIN_ALIAS_RID_REMOTE_DESKTOP_USERS == 0x22B, "alias table drifted from winnt.h");
static_assert(DOMAIN_ALIAS_RID_NETWORK_CONFIGURATION_OPS == 0x22C, "alias table drifted from winnt.h");
static_assert(DOMAIN_ALIAS_RID_DCOM_USERS == 0x232, "alias table drifted from winnt.h");
static_assert(DOMAIN_ALIAS_RID_IUSERS == 0x238, "alias table drifted from winnt.h");
static_assert(DOMAIN_USER_RID_ADMIN == 0x1F4, "user rid table drifted from winnt.h");
static_assert(DOMAIN_USER_RID_GUEST == 0x1F5, "user rid table drifted from winnt.h");

static bool g_en = false;
static std::map<std::wstring, std::wstring> g_cache;   // имя в нижнем регистре -> англ. имя

void SetEnglishNames(bool on) {
    if (g_en == on) return;
    g_en = on;
    g_cache.clear();          // при выключении кэш не нужен, при включении — устарел
}

bool EnglishNamesOn() { return g_en; }

static std::wstring Lower(std::wstring s) {
    for (size_t i = 0; i < s.size(); ++i) s[i] = static_cast<wchar_t>(towlower(s[i]));
    return s;
}

std::wstring EnNameOfSid(const std::wstring& sid) { return EnNameOfSidText(sid.c_str()); }

std::wstring EnNameOfAccount(const std::wstring& name) {
    if (name.empty()) return std::wstring();
    std::wstring key = Lower(name);
    std::map<std::wstring, std::wstring>::iterator it = g_cache.find(key);
    if (it != g_cache.end()) return it->second;      // и отрицательный результат тоже
    std::wstring en;
    DWORD cbSid = 0, cbDom = 0;
    SID_NAME_USE use = SidTypeUnknown;
    LookupAccountNameW(nullptr, name.c_str(), nullptr, &cbSid, nullptr, &cbDom, &use);
    if (GetLastError() == ERROR_INSUFFICIENT_BUFFER && cbSid && cbDom) {
        std::vector<BYTE> raw(cbSid);
        std::vector<wchar_t> dom(cbDom);
        use = SidTypeUnknown;
        if (LookupAccountNameW(nullptr, name.c_str(), reinterpret_cast<PSID>(&raw[0]), &cbSid,
                               &dom[0], &cbDom, &use) && IsValidSid(reinterpret_cast<PSID>(&raw[0]))) {
            LPWSTR text = nullptr;
            if (ConvertSidToStringSidW(reinterpret_cast<PSID>(&raw[0]), &text)) {
                en = EnNameOfSidText(text);
                LocalFree(text);
            }
        }
    }
    g_cache.insert(std::make_pair(key, en));
    return en;
}

std::wstring DisplayNameOf(const std::wstring& name) {
    if (!g_en) return name;
    std::wstring en = EnNameOfAccount(name);
    return en.empty() ? name : en;
}

std::wstring DisplayNamePair(const std::wstring& name) {
    if (!g_en) return name;
    std::wstring en = EnNameOfAccount(name);
    if (en.empty() || en == name) return name;
    return en + L" (" + name + L")";
}
