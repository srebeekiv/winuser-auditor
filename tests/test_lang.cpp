// Проверка двух языковых таблиц: одинаковое количество строк, непустые строки и
// одинаковый набор спецификаторов формата у каждой пары ru/en (иначе Fmt испортит строку).
#include "../src/lang.h"
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>

static int fails = 0;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL line %d: %s\n", __LINE__, #c); ++fails; } } while (0)

static std::string Specs(const wchar_t* t) {
    std::string r;
    for (const wchar_t* p = t; *p; ++p) {
        if (*p != L'%') continue;
        ++p;
        if (!*p) break;
        std::string tok(1, '%');
        while (*p && wcschr(L"-+ #0123456789.hlLzj", *p)) { tok += (char)*p; ++p; }
        if (!*p) break;
        tok += (char)*p;                       // буква преобразования: d, u, ls, lc, s…
        if (tok == "%%") continue;
        if (!r.empty()) r += ' ';
        r += tok;
    }
    return r;
}

int main() {
    CHECK(S__COUNT > 200);
    for (int id = 0; id < S__COUNT; ++id) {
        const wchar_t* ru = LangText(1, (StrId)id);
        const wchar_t* en = LangText(2, (StrId)id);
        if (!ru || !ru[0]) { std::printf("FAIL: пустая русская строка id=%d\n", id); ++fails; continue; }
        if (!en || !en[0]) { std::printf("FAIL: пустая английская строка id=%d\n", id); ++fails; continue; }
        if (Specs(ru) != Specs(en)) {
            std::printf("FAIL: форматы не совпали id=%d  ru[%s] en[%s]\n", id, Specs(ru).c_str(), Specs(en).c_str());
            ++fails;
        }
    }
    // переключатель языка действительно меняет вывод
    SetLang(1);
    std::wstring a = Tr(S_APP_TITLE);
    SetLang(2);
    std::wstring b = Tr(S_APP_TITLE);
    CHECK(a != b);
    SetLang(1);
    if (!fails) std::printf("OK\n");
    return fails ? 1 : 0;
}
