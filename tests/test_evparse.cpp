// Тест разбора XML событий (запускается на Linux/Windows: make test)
#include "../src/evparse.h"
#include <cstdio>
#include <cstdlib>

static int fails = 0;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL line %d: %s\n", __LINE__, #c); ++fails; } } while (0)

static const wchar_t* kLogon =
    L"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
    L"<Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/>"
    L"<EventID>4624</EventID><Version>2</Version><Level>0</Level><Task>12544</Task><Opcode>0</Opcode>"
    L"<Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime='2026-12-15T03:59:26.437000000Z'/>"
    L"<EventRecordID>1234</EventRecordID><Computer>User-PC</Computer></System><EventData>"
    L"<Data Name='SubjectUserSid'>S-1-5-18</Data><Data Name='SubjectUserName'>USER-PC$</Data>"
    L"<Data Name='TargetUserName'>Ivan &amp; Co</Data><Data Name='TargetDomainName'>USER-PC</Data>"
    L"<Data Name='TargetLogonId'>0x2a3b4c</Data><Data Name='LogonType'>10</Data>"
    L"<Data Name='WorkstationName'>CLIENT-7</Data><Data Name='IpAddress'>192.168.1.50</Data>"
    L"<Data Name='IpPort'>51234</Data><Data Name='ProcessName'>C:\\Windows\\System32\\svchost.exe</Data>"
    L"<Data Name='TargetOutboundUserName'>-</Data><Data Name='Empty' /></EventData></Event>";

int main() {
    std::wstring x = kLogon, v;
    CHECK(ev::ParseEventId(x) == 4624);
    CHECK(ev::FindData(x, L"TargetUserName", v) && v == L"Ivan & Co");
    CHECK(ev::FindData(x, L"LogonType", v) && v == L"10");
    CHECK(ev::FindData(x, L"IpAddress", v) && v == L"192.168.1.50");
    CHECK(ev::FindData(x, L"TargetLogonId", v) && v == L"0x2a3b4c");
    CHECK(ev::FindData(x, L"Empty", v) && v.empty());
    CHECK(!ev::FindData(x, L"Nope", v));
    CHECK(!ev::FindData(x, L"User", v));  // не должно совпадать по префиксу
    // 2026-12-15T03:59:26.437Z → FILETIME
    uint64_t ft = ev::ParseSystemTime(x);
    uint64_t unix_s = ft / 10000000ULL - 11644473600ULL;
    CHECK(unix_s == 1797307166ULL);  // 2026-12-15 03:59:26 UTC
    CHECK(ft % 10000000ULL == 4370000ULL);
    // событие с двойными кавычками и Qualifiers
    std::wstring y = L"<Event><System><EventID Qualifiers=\"0\">4625</EventID><TimeCreated SystemTime=\"2020-01-01T00:00:00Z\"/></System>"
                     L"<EventData><Data Name=\"SubStatus\">0xc000006a</Data></EventData></Event>";
    CHECK(ev::ParseEventId(y) == 4625);
    CHECK(ev::FindData(y, L"SubStatus", v) && v == L"0xc000006a");
    CHECK(ev::ParseSystemTime(y) / 10000000ULL - 11644473600ULL == 1577836800ULL);
    CHECK(ev::ParseSystemTime(L"<x/>") == 0);
    if (!fails) std::printf("OK\n");
    return fails ? 1 : 0;
}
