#include "lang.h"
#include <cstdarg>
#include <cwchar>

static const wchar_t* kText[S__COUNT] = {
#define X(id, txt) txt,
    STRING_TABLE(X)
#undef X
};

const wchar_t* Tr(StrId id) { return kText[id]; }

std::wstring Fmt(StrId id, ...) {
    wchar_t buf[1024];
    va_list ap;
    va_start(ap, id);
    vswprintf(buf, 1024, kText[id], ap);
    va_end(ap);
    return buf;
}
