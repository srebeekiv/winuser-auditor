#include "lang.h"
#include <cstdarg>
#include <cwchar>

static const wchar_t* kRu[S__COUNT] = {
#define X(id, txt) txt,
    STRING_TABLE_RU(X)
#undef X
};

static const wchar_t* kEn[S__COUNT] = {
#define X(id, txt) txt,
    STRING_TABLE_EN(X)
#undef X
};

static int g_lang = 1;   // 1 = русский, 2 = английский

void SetLang(int lang) { g_lang = (lang == 2) ? 2 : 1; }
int CurLang() { return g_lang; }
const wchar_t* LangText(int lang, StrId id) { return lang == 2 ? kEn[id] : kRu[id]; }

const wchar_t* Tr(StrId id) { return LangText(g_lang, id); }

std::wstring Fmt(StrId id, ...) {
    wchar_t buf[2048];
    va_list ap;
    va_start(ap, id);
    vswprintf(buf, sizeof(buf) / sizeof(buf[0]), LangText(g_lang, id), ap);
    va_end(ap);
    return buf;
}
