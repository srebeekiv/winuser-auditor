#include "events.h"
#include "evparse.h"
#include <winevt.h>
#include <ntsecapi.h>
#include <map>
#include <set>
#include <algorithm>

static const size_t kMaxEvents = 5000;

static std::wstring ToLower(std::wstring s) { CharLowerBuffW(&s[0], (DWORD)s.size()); return s; }
static std::wstring ToUpper(std::wstring s) { CharUpperBuffW(&s[0], (DWORD)s.size()); return s; }

static std::wstring BuildXPath(const std::wstring& user) {
    // Фильтр по имени делаем на стороне службы журналов (быстро). XPath чувствителен к регистру,
    // поэтому добавляем варианты регистра (для 4625 имя берётся «как введено»).
    std::set<std::wstring> v = {user, ToLower(user), ToUpper(user)};
    std::wstring cond;
    for (auto& n : v) {
        if (!cond.empty()) cond += L" or ";
        cond += L"Data[@Name='TargetUserName']=\"" + n + L"\"";
    }
    // 4720…4781 — управление учётной записью (история изменений). У 4781 поля TargetUserName нет,
    // там имена в OldUserName/NewUserName, поэтому условие по имени расширяем.
    std::wstring cond2;
    for (auto& n : v) {
        if (!cond2.empty()) cond2 += L" or ";
        cond2 += L"Data[@Name='OldUserName']=\"" + n + L"\" or Data[@Name='NewUserName']=\"" + n + L"\"";
    }
    return L"*[System[(EventID=4624 or EventID=4625 or EventID=4634 or EventID=4647 or EventID=4720 or"
           L" EventID=4722 or EventID=4723 or EventID=4724 or EventID=4725 or EventID=4726 or EventID=4738 or"
           L" EventID=4740 or EventID=4767 or EventID=4781)] and EventData[" + cond + L" or " + cond2 + L"]]";
}

static bool ParseEvent(const std::wstring& xml, LogEvent& e) {
    e.id = ev::ParseEventId(xml);
    e.ft = ev::ParseSystemTime(xml);
    if (!e.id) return false;
    std::wstring t;
    ev::FindData(xml, L"TargetUserName", e.user);
    ev::FindData(xml, L"TargetDomainName", e.domain);
    ev::FindData(xml, L"TargetLogonId", e.logonId);
    ev::FindData(xml, L"IpAddress", e.ip);
    ev::FindData(xml, L"WorkstationName", e.workstation);
    ev::FindData(xml, L"ProcessName", e.process);
    ev::FindData(xml, L"Status", e.status);
    ev::FindData(xml, L"SubStatus", e.subStatus);
    if (ev::FindData(xml, L"LogonType", t) && !t.empty()) e.logonType = (int)wcstol(t.c_str(), nullptr, 10);
    ev::FindData(xml, L"SubjectUserName", e.subject);
    ev::FindData(xml, L"OldUserName", e.oldName);
    ev::FindData(xml, L"NewUserName", e.newName);
    if (e.workstation.empty()) ev::FindData(xml, L"CallerComputerName", e.workstation);
    return true;
}

static void ComputeDurations(std::vector<LogEvent>& evs) {
    // evs: новые сверху. Идём от старых к новым; LogonId уникален только в пределах загрузки ОС,
    // поэтому пара «вход → выход» закрывается при первом выходе с тем же LogonId.
    std::map<std::wstring, size_t> open;
    for (size_t k = evs.size(); k-- > 0;) {
        LogEvent& e = evs[k];
        if (e.logonId.empty()) continue;
        if (e.id == 4624) {
            open[e.logonId] = k;
        } else if (e.id == 4634 || e.id == 4647) {
            auto it = open.find(e.logonId);
            if (it != open.end()) {
                LogEvent& l = evs[it->second];
                if (e.ft >= l.ft) { l.durationSec = (e.ft - l.ft) / 10000000ULL; l.hasDuration = true; }
                open.erase(it);
            }
        }
    }
}

void QueryUserEvents(const std::wstring& user, volatile LONG* cancel, HWND notify,
                     UINT progressMsg, WPARAM serial, LoadResult& out) {
    EVT_HANDLE q = EvtQuery(nullptr, L"Security", BuildXPath(user).c_str(),
                            EvtQueryChannelPath | EvtQueryReverseDirection);
    if (!q) { out.error = GetLastError(); return; }

    std::vector<wchar_t> buf(16384);
    size_t scanned = 0;
    bool stop = false;
    while (!stop && !*cancel) {
        EVT_HANDLE hs[64];
        DWORD got = 0;
        if (!EvtNext(q, 64, hs, 1000, 0, &got)) {
            DWORD e = GetLastError();
            if (e == ERROR_TIMEOUT) continue;
            if (e != ERROR_NO_MORE_ITEMS) out.error = e;
            break;
        }
        for (DWORD i = 0; i < got; ++i) {
            if (!stop && !*cancel) {
                DWORD used = 0, props = 0;
                BOOL ok = EvtRender(nullptr, hs[i], EvtRenderEventXml, (DWORD)(buf.size() * sizeof(wchar_t)),
                                    buf.data(), &used, &props);
                if (!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
                    buf.resize(used / sizeof(wchar_t) + 1);
                    ok = EvtRender(nullptr, hs[i], EvtRenderEventXml, (DWORD)(buf.size() * sizeof(wchar_t)),
                                   buf.data(), &used, &props);
                }
                if (ok) {
                    LogEvent e;
                    if (ParseEvent(buf.data(), e) && _wcsicmp(e.user.c_str(), user.c_str()) == 0) {
                        out.events.push_back(std::move(e));
                        if (out.events.size() >= kMaxEvents) { out.truncated = true; stop = true; }
                    }
                }
            }
            EvtClose(hs[i]);
        }
        scanned += got;
        PostMessageW(notify, progressMsg, serial, (LPARAM)out.events.size());
    }
    EvtClose(q);
    ComputeDurations(out.events);
}

// ---------- политика аудита (подкатегории «Вход в систему» / «Выход из системы») ----------
static const GUID kSubLogon  = {0x0CCE9215, 0x69AE, 0x11D9, {0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30}};
static const GUID kSubLogoff = {0x0CCE9216, 0x69AE, 0x11D9, {0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30}};
static const GUID kCatLogon  = {0x69979849, 0x797A, 0x11D9, {0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30}};

typedef BOOLEAN (WINAPI *PFN_AuditQuery)(const GUID*, ULONG, PAUDIT_POLICY_INFORMATION*);
typedef BOOLEAN (WINAPI *PFN_AuditSet)(const AUDIT_POLICY_INFORMATION*, ULONG);
typedef VOID (WINAPI *PFN_AuditFree)(PVOID);

AuditState QueryAuditState() {
    AuditState st;
    HMODULE m = GetModuleHandleW(L"advapi32.dll");
    if (!m) return st;
    PFN_AuditQuery q = (PFN_AuditQuery)GetProcAddress(m, "AuditQuerySystemPolicy");
    PFN_AuditFree f = (PFN_AuditFree)GetProcAddress(m, "AuditFree");
    if (!q || !f) return st;
    GUID g[2] = {kSubLogon, kSubLogoff};
    PAUDIT_POLICY_INFORMATION p = nullptr;
    if (!q(g, 2, &p) || !p) return st;
    st.ok = true;
    st.logonSuccess  = (p[0].AuditingInformation & POLICY_AUDIT_EVENT_SUCCESS) != 0;
    st.logonFailure  = (p[0].AuditingInformation & POLICY_AUDIT_EVENT_FAILURE) != 0;
    st.logoffSuccess = (p[1].AuditingInformation & POLICY_AUDIT_EVENT_SUCCESS) != 0;
    f(p);
    return st;
}

bool EnableLogonAudit(DWORD& err) {
    err = 0;
    HMODULE m = GetModuleHandleW(L"advapi32.dll");
    PFN_AuditSet s = m ? (PFN_AuditSet)GetProcAddress(m, "AuditSetSystemPolicy") : nullptr;
    if (!s) { err = ERROR_PROC_NOT_FOUND; return false; }
    AUDIT_POLICY_INFORMATION p[2] = {};
    p[0].AuditSubCategoryGuid = kSubLogon;
    p[0].AuditCategoryGuid = kCatLogon;
    p[0].AuditingInformation = POLICY_AUDIT_EVENT_SUCCESS | POLICY_AUDIT_EVENT_FAILURE;
    p[1].AuditSubCategoryGuid = kSubLogoff;
    p[1].AuditCategoryGuid = kCatLogon;
    p[1].AuditingInformation = POLICY_AUDIT_EVENT_SUCCESS | POLICY_AUDIT_EVENT_FAILURE;
    if (!s(p, 2)) { err = GetLastError(); return false; }
    return true;
}

void EnableSecurityPrivilege() {
    HANDLE t;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t)) return;
    TOKEN_PRIVILEGES tp = {};
    tp.PrivilegeCount = 1;
    if (LookupPrivilegeValueW(nullptr, L"SeSecurityPrivilege", &tp.Privileges[0].Luid)) {
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(t, FALSE, &tp, 0, nullptr, nullptr);
    }
    CloseHandle(t);
}
