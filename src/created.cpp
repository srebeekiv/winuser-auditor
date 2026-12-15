#include "created.h"
#include "evparse.h"
#include <winevt.h>
#include <sddl.h>
#include <algorithm>

static std::wstring Lower(std::wstring s) {
    if (!s.empty()) CharLowerBuffW(&s[0], (DWORD)s.size());
    return s;
}

static std::wstring ComputerName() {
    static std::wstring cached;
    if (cached.empty()) {
        wchar_t b[MAX_COMPUTERNAME_LENGTH + 2];
        DWORD n = (DWORD)(sizeof(b) / sizeof(b[0]));
        if (GetComputerNameW(b, &n)) cached = Lower(std::wstring(b, n));
    }
    return cached;
}

bool AccountSid(const std::wstring& user, std::wstring& sid, std::wstring& domain) {
    sid.clear();
    domain.clear();
    if (user.empty()) return false;
    DWORD cbSid = 0, cbDom = 0;
    SID_NAME_USE use = SidTypeUnknown;
    LookupAccountNameW(nullptr, user.c_str(), nullptr, &cbSid, nullptr, &cbDom, &use);   // только за размерами
    if (!cbSid) return false;
    std::vector<BYTE> sidBuf(cbSid);
    if (cbDom < 32) cbDom = 32;
    std::wstring dom(cbDom, L'\0');
    if (!LookupAccountNameW(nullptr, user.c_str(), reinterpret_cast<PSID>(sidBuf.data()), &cbSid,
                            &dom[0], &cbDom, &use))
        return false;
    dom.resize(wcslen(dom.c_str()));
    domain = dom;
    LPWSTR s = nullptr;
    if (!ConvertSidToStringSidW(reinterpret_cast<PSID>(sidBuf.data()), &s) || !s) return false;
    sid = s;
    LocalFree(s);
    return !sid.empty();
}

std::wstring ProfilePath(const std::wstring& sid) {
    if (sid.empty()) return L"";
    std::wstring key = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\" + sid;
    HKEY k;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.c_str(), 0, KEY_READ, &k) != ERROR_SUCCESS) return L"";
    wchar_t raw[MAX_PATH * 2] = L"", dir[MAX_PATH * 2] = L"";
    DWORD cb = sizeof(raw), type = 0;
    LONG r = RegQueryValueExW(k, L"ProfileImagePath", nullptr, &type, reinterpret_cast<BYTE*>(raw), &cb);
    RegCloseKey(k);
    if (r != ERROR_SUCCESS || (type != REG_EXPAND_SZ && type != REG_SZ) || !raw[0]) return L"";
    if (!ExpandEnvironmentStringsW(raw, dir, (DWORD)(sizeof(dir) / sizeof(dir[0])))) return L"";
    size_t n = wcslen(dir);
    while (n > 2 && (dir[n - 1] == L'\\' || dir[n - 1] == L'/')) dir[--n] = L'\0';   // каталог, а не содержимое
    return dir;
}

ULONGLONG ProfileCreated(const std::wstring& sid) {
    std::wstring dir = ProfilePath(sid);
    if (dir.empty()) return 0;
    WIN32_FILE_ATTRIBUTE_DATA fa;
    if (!GetFileAttributesExW(dir.c_str(), GetFileExInfoStandard, &fa)) return 0;
    return (ULONGLONG)fa.ftCreationTime.dwHighDateTime << 32 | fa.ftCreationTime.dwLowDateTime;
}

ULONGLONG CreatedFromLog::Lookup(const std::wstring& sid, const std::wstring& name) const {
    // Совпадение по SID предпочтительнее: оно остаётся верным после переименования учётки
    if (!sid.empty()) {
        std::map<std::wstring, ULONGLONG>::const_iterator it = bySid.find(sid);
        if (it != bySid.end()) return it->second;
    }
    std::map<std::wstring, ULONGLONG>::const_iterator it = byName.find(Lower(name));
    return it == byName.end() ? 0 : it->second;
}

// Имя поля с SID созданной учётки различается: в 4720 это Sid, в отдельных версиях TargetUserSid
static std::wstring SidOf4720(const std::wstring& xml) {
    std::wstring v;
    if (ev::FindData(xml, L"TargetUserSid", v) && !v.empty()) return v;
    if (ev::FindData(xml, L"Sid", v) && !v.empty()) return v;
    return L"";
}

static bool Needed(const std::vector<AccountKey>& wants, const std::wstring& sid, const std::wstring& lname) {
    for (size_t i = 0; i < wants.size(); ++i) {
        if (!sid.empty() && !wants[i].sid.empty() && wants[i].sid == sid) return true;
        if (!lname.empty() && wants[i].name == lname) return true;
    }
    return false;
}

// wants[i].name здесь уже в нижнем регистре
static void ScanEvent(const std::wstring& xml, const std::vector<AccountKey>& wants, CreatedFromLog& out) {
    std::wstring name;
    if (!ev::FindData(xml, L"TargetUserName", name) || name.empty()) return;
    std::wstring lname = Lower(name);
    std::wstring sid = SidOf4720(xml);
    if (!Needed(wants, sid, lname)) return;
    std::wstring dom;
    ev::FindData(xml, L"TargetDomainName", dom);
    // Событие из другого домена (зеркало, совпадающее имя) — не наша локальная учётка
    if (!dom.empty() && Lower(dom) != ComputerName()) return;
    ULONGLONG ft = ev::ParseSystemTime(xml);
    if (!ft) return;
    // идём сверху (новые первыми): записываем только первое (= самое свежее) вхождение
    if (!sid.empty() && out.bySid.find(sid) == out.bySid.end()) out.bySid[sid] = ft;
    if (out.byName.find(lname) == out.byName.end()) out.byName[lname] = ft;
}

void LoadCreatedFromLog(const std::vector<AccountKey>& wants, volatile LONG* cancel, CreatedFromLog& out) {
    if (wants.empty()) return;
    ComputerName();
    EVT_HANDLE q = EvtQuery(nullptr, L"Security", L"*[System[(EventID=4720)]]",
                            EvtQueryChannelPath | EvtQueryReverseDirection | EvtQueryTolerateQueryErrors);
    if (!q) { out.error = GetLastError(); return; }

    std::vector<wchar_t> buf(8192);
    const DWORD kDeadlineMs = 15000;      // не держим сбор списка дольше
    const unsigned kMaxScanned = 100000;  // страховка на больших журналах доменного контроллера
    DWORD start = GetTickCount();
    while (true) {
        if (cancel && *cancel) break;
        EVT_HANDLE hs[64];
        DWORD got = 0;
        if (!EvtNext(q, 64, hs, 1000, 0, &got)) {
            DWORD e = GetLastError();
            if (e == ERROR_TIMEOUT) {
                if (GetTickCount() - start > kDeadlineMs) { out.partial = true; break; }
                continue;
            }
            if (e != ERROR_NO_MORE_ITEMS) out.error = e;
            break;
        }
        for (DWORD i = 0; i < got; ++i) {
            DWORD used = 0, props = 0;
            BOOL ok = EvtRender(nullptr, hs[i], EvtRenderEventXml, (DWORD)(buf.size() * sizeof(wchar_t)),
                                buf.data(), &used, &props);
            if (!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
                buf.resize(used / sizeof(wchar_t) + 1);
                ok = EvtRender(nullptr, hs[i], EvtRenderEventXml, (DWORD)(buf.size() * sizeof(wchar_t)),
                               buf.data(), &used, &props);
            }
            if (ok) ScanEvent(buf.data(), wants, out);
            EvtClose(hs[i]);
        }
        out.scanned += got;
        bool all = true;
        for (size_t i = 0; i < wants.size(); ++i)
            if (!out.bySid.count(wants[i].sid) && !out.byName.count(wants[i].name)) { all = false; break; }
        if (all) break;
        if (out.scanned >= kMaxScanned || GetTickCount() - start > kDeadlineMs) { out.partial = true; break; }
    }
    EvtClose(q);
}
