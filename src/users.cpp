#include "users.h"
#include "created.h"
#include <lm.h>
#include <wtsapi32.h>
#include <cstdio>
#include "lang.h"

static ULONGLONG UnixToFileTime(DWORD secs) {
    if (secs == 0) return 0;
    return (ULONGLONG(secs) + 11644473600ULL) * 10000000ULL;
}

static void LoadGroups(UserInfo& u) {
    LPBYTE buf = nullptr;
    DWORD read = 0, total = 0;
    NET_API_STATUS st = NetUserGetLocalGroups(nullptr, u.name.c_str(), 0, 0, &buf,
                                              MAX_PREFERRED_LENGTH, &read, &total);
    if (st == NERR_Success && buf) {
        LOCALGROUP_USERS_INFO_0* g = reinterpret_cast<LOCALGROUP_USERS_INFO_0*>(buf);
        for (DWORD i = 0; i < read; ++i) u.groups.push_back(g[i].lgrui0_name);
    }
    if (buf) NetApiBufferFree(buf);
}

bool LoadUsers(std::vector<UserInfo>& out, std::wstring& err) {
    out.clear();
    DWORD resume = 0;
    NET_API_STATUS st;
    do {
        LPBYTE buf = nullptr;
        DWORD read = 0, total = 0;
        st = NetUserEnum(nullptr, 3, FILTER_NORMAL_ACCOUNT, &buf, MAX_PREFERRED_LENGTH,
                         &read, &total, &resume);
        if (st != NERR_Success && st != ERROR_MORE_DATA) {
            err = Fmt(S_ERR_ENUM, (unsigned long)st);
            if (buf) NetApiBufferFree(buf);
            return false;
        }
        USER_INFO_3* p = reinterpret_cast<USER_INFO_3*>(buf);
        for (DWORD i = 0; i < read; ++i) {
            UserInfo u;
            u.name = p[i].usri3_name ? p[i].usri3_name : L"";
            u.fullName = p[i].usri3_full_name ? p[i].usri3_full_name : L"";
            u.comment = p[i].usri3_comment ? p[i].usri3_comment : L"";
            u.flags = p[i].usri3_flags;
            u.rid = p[i].usri3_user_id;
            u.lastLogonFt = UnixToFileTime(p[i].usri3_last_logon);
            u.passwordAgeSec = p[i].usri3_password_age;
            u.numLogons = p[i].usri3_num_logons;
            u.badPwCount = p[i].usri3_bad_pw_count;
            std::wstring dom;
            if (AccountSid(u.name, u.sid, dom)) {        // резервный источник даты — папка профиля
                u.createdFt = ProfileCreated(u.sid);
                u.createdSrc = u.createdFt ? CS_PROFILE : CS_NONE;
            }
            LoadGroups(u);
            out.push_back(u);
        }
        if (buf) NetApiBufferFree(buf);
    } while (st == ERROR_MORE_DATA);
    return true;
}

static std::wstring QueryStr(DWORD sid, WTS_INFO_CLASS c) {
    LPWSTR s = nullptr;
    DWORD n = 0;
    std::wstring r;
    if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, sid, c, &s, &n) && s) r = s;
    if (s) WTSFreeMemory(s);
    return r;
}

static ULONGLONG LI(const LARGE_INTEGER& l) { return (ULONGLONG)l.QuadPart; }

void LoadSessions(std::vector<SessionInfo>& out) {
    out.clear();
    PWTS_SESSION_INFOW p = nullptr;
    DWORD n = 0;
    if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &p, &n)) return;
    for (DWORD i = 0; i < n; ++i) {
        SessionInfo s;
        s.id = p[i].SessionId;
        s.state = p[i].State;
        s.station = p[i].pWinStationName ? p[i].pWinStationName : L"";
        s.user = QueryStr(s.id, WTSUserName);
        if (s.user.empty()) continue; // служебные сессии (services, listener)
        s.domain = QueryStr(s.id, WTSDomainName);
        LPWSTR raw = nullptr;
        DWORD bytes = 0;
        if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, s.id, WTSSessionInfo, &raw, &bytes)
            && raw && bytes >= sizeof(WTSINFOW)) {
            WTSINFOW* w = reinterpret_cast<WTSINFOW*>(raw);
            s.logonFt = LI(w->LogonTime);
            s.lastInputFt = LI(w->LastInputTime);
            s.nowFt = LI(w->CurrentTime);
        }
        if (raw) WTSFreeMemory(raw);
        out.push_back(s);
    }
    WTSFreeMemory(p);
}

std::wstring FormatFileTime(ULONGLONG ft) {
    if (ft == 0) return L"";
    FILETIME f;
    f.dwLowDateTime = (DWORD)(ft & 0xFFFFFFFF);
    f.dwHighDateTime = (DWORD)(ft >> 32);
    SYSTEMTIME utc, loc;
    if (!FileTimeToSystemTime(&f, &utc)) return L"";
    if (!SystemTimeToTzSpecificLocalTime(nullptr, &utc, &loc)) loc = utc;
    // Формат даты/времени — по региональным настройкам пользователя
    wchar_t d[64] = L"", t[64] = L"";
    GetDateFormatW(LOCALE_USER_DEFAULT, DATE_SHORTDATE, &loc, nullptr, d, 64);
    GetTimeFormatW(LOCALE_USER_DEFAULT, 0, &loc, nullptr, t, 64);
    return std::wstring(d) + L" " + t;
}

std::wstring FormatDuration(ULONGLONG s) {
    wchar_t b[64];
    if (s < 60) { swprintf(b, 64, Tr(S_DUR_SEC), (unsigned long long)s); return b; }
    ULONGLONG m = s / 60, h = m / 60, d = h / 24;
    if (d > 0) swprintf(b, 64, Tr(S_DUR_DH), (unsigned long long)d, (unsigned long long)(h % 24));
    else if (h > 0) swprintf(b, 64, Tr(S_DUR_HM), (unsigned long long)h, (unsigned long long)(m % 60));
    else swprintf(b, 64, Tr(S_DUR_MIN), (unsigned long long)m);
    return b;
}

std::wstring SessionStateName(DWORD st) {
    switch (st) {
    case WTSActive: return Tr(S_SES_ACTIVE);
    case WTSConnected: return Tr(S_SES_CONNECTED);
    case WTSConnectQuery: return Tr(S_SES_CONNECTQUERY);
    case WTSShadow: return Tr(S_SES_SHADOW);
    case WTSDisconnected: return Tr(S_SES_DISCONNECTED);
    case WTSIdle: return Tr(S_SES_IDLE);
    case WTSListen: return Tr(S_SES_LISTEN);
    case WTSReset: return Tr(S_SES_RESET);
    case WTSDown: return Tr(S_SES_DOWN);
    case WTSInit: return Tr(S_SES_INIT);
    }
    return Tr(S_SES_UNKNOWN);
}

std::wstring AccountStateText(DWORD f) {
    std::wstring s = (f & UF_ACCOUNTDISABLE) ? Tr(S_ACCT_DISABLED) : Tr(S_ACCT_ENABLED);
    if (f & UF_LOCKOUT) s += std::wstring(L", ") + Tr(S_ACCT_LOCKED);
    return s;
}
