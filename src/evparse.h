// Разбор XML событий журнала Windows (EvtRender → XML). Не зависит от локали системы:
// имена полей (TargetUserName, LogonType, IpAddress…) в XML всегда английские.
// Файл переносимый (без Win32) — покрыт тестами в tests/.
#pragma once
#include <string>
#include <cstdint>
#include <cwchar>

namespace ev {

inline std::wstring Unescape(const std::wstring& s) {
    if (s.find(L'&') == std::wstring::npos) return s;
    static const struct { const wchar_t* e; wchar_t c; } t[] = {
        {L"&amp;", L'&'}, {L"&lt;", L'<'}, {L"&gt;", L'>'}, {L"&quot;", L'"'}, {L"&apos;", L'\''}};
    std::wstring o;
    for (size_t i = 0; i < s.size();) {
        bool done = false;
        if (s[i] == L'&') {
            for (auto& x : t) {
                size_t n = wcslen(x.e);
                if (s.compare(i, n, x.e) == 0) { o += x.c; i += n; done = true; break; }
            }
        }
        if (!done) o += s[i++];
    }
    return o;
}

// <Data Name='X'>value</Data>  (или <Data Name='X' />)
inline bool FindData(const std::wstring& xml, const std::wstring& name, std::wstring& out) {
    size_t pos = 0;
    while ((pos = xml.find(L"<Data Name=", pos)) != std::wstring::npos) {
        size_t q = pos + 11;
        if (q >= xml.size()) break;
        wchar_t quote = xml[q];
        if (quote != L'\'' && quote != L'"') { pos = q; continue; }
        size_t e = xml.find(quote, q + 1);
        if (e == std::wstring::npos) break;
        size_t gt = xml.find(L'>', e);
        if (gt == std::wstring::npos) break;
        if (xml.compare(q + 1, e - q - 1, name) == 0) {
            if (xml[gt - 1] == L'/') { out.clear(); return true; }
            size_t end = xml.find(L"</Data>", gt + 1);
            if (end == std::wstring::npos) return false;
            out = Unescape(xml.substr(gt + 1, end - gt - 1));
            return true;
        }
        pos = gt;
    }
    return false;
}

inline int ParseEventId(const std::wstring& xml) {
    size_t p = xml.find(L"<EventID");
    if (p == std::wstring::npos) return 0;
    p = xml.find(L'>', p);
    if (p == std::wstring::npos) return 0;
    int v = 0;
    for (++p; p < xml.size() && xml[p] >= L'0' && xml[p] <= L'9'; ++p) v = v * 10 + (xml[p] - L'0');
    return v;
}

static inline int64_t DaysFromCivil(int y, unsigned m, unsigned d) {
    y -= m <= 2;
    const int era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = (unsigned)(y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return (int64_t)era * 146097 + (int64_t)doe - 719468;
}

// TimeCreated SystemTime='2026-12-15T03:59:26.437000000Z' → FILETIME (100 нс от 1601), 0 при ошибке
inline uint64_t ParseSystemTime(const std::wstring& xml) {
    size_t p = xml.find(L"SystemTime=");
    if (p == std::wstring::npos) return 0;
    p += 12;  // пропускаем SystemTime= и кавычку
    auto num = [&](int n, int& out) {
        out = 0;
        for (int i = 0; i < n; ++i) {
            if (p >= xml.size() || xml[p] < L'0' || xml[p] > L'9') return false;
            out = out * 10 + (xml[p++] - L'0');
        }
        return true;
    };
    int Y, M, D, h, mi, s;
    if (!num(4, Y)) return 0;
    ++p;
    if (!num(2, M)) return 0;
    ++p;
    if (!num(2, D)) return 0;
    ++p;
    if (!num(2, h)) return 0;
    ++p;
    if (!num(2, mi)) return 0;
    ++p;
    if (!num(2, s)) return 0;
    uint64_t frac = 0;
    if (p < xml.size() && xml[p] == L'.') {
        ++p;
        int digits = 0;
        while (p < xml.size() && xml[p] >= L'0' && xml[p] <= L'9') {
            if (digits < 7) { frac = frac * 10 + (xml[p] - L'0'); ++digits; }
            ++p;
        }
        while (digits++ < 7) frac *= 10;
    }
    int64_t secs = DaysFromCivil(Y, (unsigned)M, (unsigned)D) * 86400 + h * 3600 + mi * 60 + s;
    return ((uint64_t)(secs + 11644473600LL)) * 10000000ULL + frac;
}

}  // namespace ev
