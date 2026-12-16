// Английские имена встроенных локальных групп и учётных записей Windows по RID.
// Нужны для режима Force EN: на локализованной машине SAM-имена тоже локализованы
// («Администраторы», «Пользователи»), а показать их по-английски хочется так же,
// как это делают оснастки с английским интерфейсом.
//
// Таблица намеренно без <windows.h> — её проверяет tests/test_aliasnames.cpp.
// Совпадение RID с winnt.h контролирует static_assert в src/wellknown.cpp.
#pragma once

#include <cstddef>

#define WUA_ALIAS(RID, EN) { static_cast<unsigned long>(RID), EN },

struct EnAliasEntry {
    unsigned long rid;
    const wchar_t* en;
};

// S-1-5-32-<rid> — встроенные алиасы (локальные группы) машины.
static const EnAliasEntry kEnAliases[] = {
    WUA_ALIAS(0x220, L"Administrators")
    WUA_ALIAS(0x221, L"Users")
    WUA_ALIAS(0x222, L"Guests")
    WUA_ALIAS(0x223, L"Power Users")
    WUA_ALIAS(0x224, L"Account Operators")
    WUA_ALIAS(0x225, L"Server Operators")
    WUA_ALIAS(0x226, L"Print Operators")
    WUA_ALIAS(0x227, L"Backup Operators")
    WUA_ALIAS(0x228, L"Replicator")
    WUA_ALIAS(0x229, L"RAS and IAS Servers")
    WUA_ALIAS(0x22A, L"Pre-Windows 2000 Compatible Access")
    WUA_ALIAS(0x22B, L"Remote Desktop Users")
    WUA_ALIAS(0x22C, L"Network Configuration Operators")
    WUA_ALIAS(0x22D, L"Incoming Forest Trust Builders")
    WUA_ALIAS(0x22E, L"Performance Monitor Users")
    WUA_ALIAS(0x22F, L"Performance Log Users")
    WUA_ALIAS(0x230, L"Windows Authorization Access Group")
    WUA_ALIAS(0x231, L"Terminal Server License Servers")
    WUA_ALIAS(0x232, L"Distributed COM Users")
    WUA_ALIAS(0x238, L"IIS_IUSRS")
    WUA_ALIAS(0x239, L"Cryptographic Operators")
    WUA_ALIAS(0x23D, L"Event Log Readers")
    WUA_ALIAS(0x23E, L"Certificate Service DCOM Access")
    WUA_ALIAS(0x242, L"Hyper-V Administrators")
    WUA_ALIAS(0x243, L"Access Control Assistance Operators")
    WUA_ALIAS(0x244, L"Remote Management Users")
};

// Встроенные учётные записи машины: S-1-5-21-*-<rid>.
static const EnAliasEntry kEnUsers[] = {
    WUA_ALIAS(0x1F4, L"Administrator")
    WUA_ALIAS(0x1F5, L"Guest")
};

// Хорошо известные учётные записи служб: S-1-5-18/19/20.
static const EnAliasEntry kEnServices[] = {
    WUA_ALIAS(18, L"SYSTEM")
    WUA_ALIAS(19, L"LOCAL SERVICE")
    WUA_ALIAS(20, L"NETWORK SERVICE")
};

inline const wchar_t* EnAliasName(unsigned long rid) {
    for (size_t i = 0; i < sizeof(kEnAliases) / sizeof(kEnAliases[0]); ++i)
        if (kEnAliases[i].rid == rid) return kEnAliases[i].en;
    return L"";
}

inline const wchar_t* EnUserName(unsigned long rid) {
    for (size_t i = 0; i < sizeof(kEnUsers) / sizeof(kEnUsers[0]); ++i)
        if (kEnUsers[i].rid == rid) return kEnUsers[i].en;
    return L"";
}

inline const wchar_t* EnServiceName(unsigned long rid) {
    for (size_t i = 0; i < sizeof(kEnServices) / sizeof(kEnServices[0]); ++i)
        if (kEnServices[i].rid == rid) return kEnServices[i].en;
    return L"";
}

// Разбор строки SID вида «S-1-5-32-544» без Windows API — так таблицу можно
// проверять тестом на Linux. Возвращает L"" для неизвестных и нестандартных SID.
inline unsigned long WuaNumFrom(const wchar_t* s, const wchar_t** end) {
    unsigned long v = 0;
    const wchar_t* p = s;
    while (*p >= L'0' && *p <= L'9') { v = v * 10UL + static_cast<unsigned long>(*p - L'0'); ++p; }
    if (end) *end = p;
    return v;
}

inline const wchar_t* EnAliasOf(const wchar_t* afterDash) {
    const wchar_t* e = nullptr;
    unsigned long rid = WuaNumFrom(afterDash, &e);
    if (!e || e == afterDash || *e != L'\0') return L"";
    return EnAliasName(rid);
}

inline const wchar_t* EnNameOfSidText(const wchar_t* sid) {
    if (!sid || sid[0] != L'S' || sid[1] != L'-') return L"";
    const wchar_t* e = nullptr;
    const wchar_t* p = sid + 2;
    unsigned long rev = WuaNumFrom(p, &e);
    if (!e || e == p || rev != 1 || *e != L'-') return L"";
    p = e + 1;
    unsigned long auth = WuaNumFrom(p, &e);
    if (!e || e == p || auth != 5 || *e != L'-') return L"";
    p = e + 1;
    unsigned long first = WuaNumFrom(p, &e);
    if (!e || e == p) return L"";
    if (first == 18 || first == 19 || first == 20) return *e == L'\0' ? EnServiceName(first) : L"";
    if (first == 32) return *e == L'-' ? EnAliasOf(e + 1) : L"";
    if (first != 21 || *e != L'-') return L"";
    // S-1-5-21-<a>-<b>-<c>-<rid>: ровно четыре компонента после 21, берём последний
    const wchar_t* q = e;
    unsigned long rid = 0;
    int parts = 0;
    while (*q == L'-') {
        ++q;
        rid = WuaNumFrom(q, &e);
        if (!e || e == q) return L"";
        ++parts;
        q = e;
    }
    if (*q != L'\0' || parts != 4) return L"";
    return EnUserName(rid);
}
