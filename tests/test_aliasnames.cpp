// Проверка таблицы английских имён встроенных групп/учёток и разбора строки SID.
#include "../src/aliasnames.h"

#include <cstdio>
#include <cwchar>

static int fails = 0;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL line %d: %s\n", __LINE__, #c); ++fails; } } while (0)

int main() {
    CHECK(0 == wcscmp(EnAliasName(0x220), L"Administrators"));
    CHECK(0 == wcscmp(EnAliasName(0x221), L"Users"));
    CHECK(0 == wcscmp(EnAliasName(0x222), L"Guests"));
    CHECK(0 == wcscmp(EnAliasName(0x22B), L"Remote Desktop Users"));
    CHECK(0 == wcscmp(EnAliasName(0x227), L"Backup Operators"));
    CHECK(0 == wcscmp(EnAliasName(0x244), L"Remote Management Users"));
    CHECK(0 == wcscmp(EnAliasName(0x999), L""));

    CHECK(0 == wcscmp(EnNameOfSidText(L"S-1-5-32-544"), L"Administrators"));
    CHECK(0 == wcscmp(EnNameOfSidText(L"S-1-5-32-545"), L"Users"));
    CHECK(0 == wcscmp(EnNameOfSidText(L"S-1-5-32-555"), L"Remote Desktop Users"));
    CHECK(0 == wcscmp(EnNameOfSidText(L"S-1-5-32-550"), L"Print Operators"));
    CHECK(0 == wcscmp(EnNameOfSidText(L"S-1-5-18"), L"SYSTEM"));
    CHECK(0 == wcscmp(EnNameOfSidText(L"S-1-5-19"), L"LOCAL SERVICE"));
    CHECK(0 == wcscmp(EnNameOfSidText(L"S-1-5-20"), L"NETWORK SERVICE"));
    CHECK(0 == wcscmp(EnNameOfSidText(L"S-1-5-21-123-456-789-500"), L"Administrator"));
    CHECK(0 == wcscmp(EnNameOfSidText(L"S-1-5-21-1-2-3-501"), L"Guest"));

    // обычные учётки и неизвестные формы не маппятся
    CHECK(0 == wcscmp(EnNameOfSidText(L"S-1-5-21-1-2-3-1001"), L""));
    CHECK(0 == wcscmp(EnNameOfSidText(L"S-1-1-0"), L""));
    CHECK(0 == wcscmp(EnNameOfSidText(L"S-1-5-21-1-2"), L""));
    CHECK(0 == wcscmp(EnNameOfSidText(L""), L""));
    CHECK(0 == wcscmp(EnNameOfSidText(L"S-1-5-32-544-1"), L""));
    CHECK(0 == wcscmp(EnNameOfSidText(L"BUILTIN\\Administrators"), L""));
    if (!fails) std::puts("OK");
    return fails ? 1 : 0;
}
