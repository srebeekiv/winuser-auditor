#include <windows.h>
#include <commctrl.h>
#include <algorithm>
#include <array>
#include <string>
#include <vector>
#include "common.h"
#include "detail.h"
#include "wellknown.h"
#include "events.h"
#include "created.h"
#include "autologon.h"
#include "hide.h"

#define WM_APP_DONE     (WM_APP + 1)
#define WM_APP_PROGRESS (WM_APP + 2)

enum { ID_CHK0 = 1001, ID_REFRESH = 1010, ID_AUDIT = 1011, TIMER_SAVE = 1 };
enum DCol { DC_TIME, DC_EVENT, DC_LTYPE, DC_ORIGIN, DC_IP, DC_WS, DC_PROC, DC_DUR, DC_DETAILS, DC_COUNT };
static const StrId kColIds[DC_COUNT] = {S_H_TIME, S_H_EVENT, S_H_LTYPE, S_H_ORIGIN, S_H_IP,
                                        S_H_WS, S_H_PROC, S_H_DUR, S_H_DETAILS};
static const int kColW[DC_COUNT] = {150, 190, 170, 130, 120, 120, 120, 90, 200};
static const StrId kChkIds[5] = {S_DET_F_LOGON, S_DET_F_LOGOFF, S_DET_F_FAIL, S_DET_F_HIDENET, S_DET_F_ACCT};
static const int kChkDef[5] = {1, 1, 1, 0, 1};
static const wchar_t* kClass = L"WuaDetailWnd";
static const wchar_t* kSec = L"detail";

// ---- контекст фоновой загрузки (живёт, пока жив хотя бы окно или поток) ----
struct Ctx {
    volatile LONG cancel = 0;
    volatile LONG refs = 2;
    HWND hwnd = nullptr;
    std::wstring user;
    int serial = 0;
};
static void Release(Ctx* c) { if (InterlockedDecrement(&c->refs) == 0) delete c; }

struct DState {
    HWND hwnd = nullptr, info = nullptr, chk[5] = {}, btnRefresh = nullptr, btnAudit = nullptr,
         list = nullptr, status = nullptr;
    UserInfo user;
    int infoLines = 1;
    std::wstring infoText;
    Ctx* ctx = nullptr;
    int serial = 0;
    bool loading = false, truncated = false;
    DWORD error = 0;
    size_t progress = 0;
    std::vector<LogEvent> events;
    std::vector<std::array<std::wstring, DC_COUNT>> cells;
    AuditState audit;
    int sortCol = DC_TIME;
    bool sortAsc = false;
};

static int g_open = 0;

// ---------- подготовка отображаемых значений ----------
static bool IpMeaningful(const std::wstring& ip) { return !ip.empty() && ip != L"-"; }
static bool IpLoopback(const std::wstring& ip) {
    return ip == L"::1" || ip == L"127.0.0.1" || ip == L"::ffff:127.0.0.1";
}

static std::wstring LogonTypeName(int t) {
    switch (t) {
    case 2: return Tr(S_LT_2);   case 3: return Tr(S_LT_3);   case 4: return Tr(S_LT_4);
    case 5: return Tr(S_LT_5);   case 7: return Tr(S_LT_7);   case 8: return Tr(S_LT_8);
    case 9: return Tr(S_LT_9);   case 10: return Tr(S_LT_10); case 11: return Tr(S_LT_11);
    case 12: return Tr(S_LT_12); case 13: return Tr(S_LT_13);
    }
    return Fmt(S_LT_OTHER, t);
}

static std::wstring OriginName(const LogEvent& e) {
    int t = e.logonType;
    if (t < 0) return L"";
    bool remoteIp = IpMeaningful(e.ip) && !IpLoopback(e.ip);
    if (t == 10 || t == 12) return Tr(S_OR_RDP);
    if (t == 3 || t == 8) return Tr(S_OR_NET);
    if (t == 4 || t == 5) return Tr(S_OR_SERVICE);
    if (remoteIp) return Tr(S_OR_REMOTE);   // например, повторное подключение RDP (тип 7)
    return Tr(S_OR_LOCAL);
}

// Коды причины отказа из Status/Sub Status события 4625 (NTSTATUS).
struct FailCode { const wchar_t* code; StrId what, advice; };
static const FailCode kFailCodes[] = {
    {L"0xc000006a", S_FR_6A,   S_FRA_6A},   {L"0xc000006d", S_FR_6D,   S_FRA_6D},
    {L"0xc0000064", S_FR_64,   S_FRA_64},   {L"0xc0000065", S_FR_65,   S_FRA_65},
    {L"0xc0000234", S_FR_234,  S_FRA_234},  {L"0xc0000072", S_FR_72,   S_FRA_72},
    {L"0xc0000071", S_FR_71,   S_FRA_71},   {L"0xc000006f", S_FR_6F,   S_FRA_6F},
    {L"0xc0000070", S_FR_70,   S_FRA_70},   {L"0xc000006e", S_FR_6E,   S_FRA_6E},
    {L"0xc0000193", S_FR_193,  S_FRA_193},  {L"0xc0000224", S_FR_224,  S_FRA_224},
    {L"0xc000015b", S_FR_15B,  S_FRA_15B},  {L"0xc000005e", S_FR_5E,   S_FRA_5E},
};

static std::wstring FailureCode(const LogEvent& e) {
    std::wstring c = (!e.subStatus.empty() && _wcsicmp(e.subStatus.c_str(), L"0x0") != 0) ? e.subStatus : e.status;
    if (c.empty()) return L"";
    if (!c.empty()) CharLowerBuffW(&c[0], (DWORD)c.size());
    return c;
}

static std::wstring FailureReason(const LogEvent& e) {
    std::wstring c = FailureCode(e);
    if (c.empty()) return L"";
    for (size_t i = 0; i < sizeof(kFailCodes) / sizeof(kFailCodes[0]); ++i)
        if (c == kFailCodes[i].code) return Tr(kFailCodes[i].what);
    return Fmt(S_FR_CODE, c.c_str());
}

// Справочник для меню «Справка → Коды отказа входа»
std::wstring FailureGlossary() {
    std::wstring t = std::wstring(Tr(S_FAIL_INTRO)) + L"\r\n\r\n";
    for (size_t i = 0; i < sizeof(kFailCodes) / sizeof(kFailCodes[0]); ++i) {
        std::wstring line = std::wstring(kFailCodes[i].code) + L" — " + Tr(kFailCodes[i].what) + L".";
        t += line + L"\r\n   " + std::wstring(Tr(kFailCodes[i].advice)) + L"\r\n\r\n";
    }
    t += Tr(S_ACCT_LOCALNOTE);
    return t;
}

static void BuildCells(const LogEvent& e, std::array<std::wstring, DC_COUNT>& c) {
    c[DC_TIME] = FormatFileTime(e.ft);
    switch (e.id) {
    case 4624: c[DC_EVENT] = Tr(S_EV_LOGON); break;
    case 4634: c[DC_EVENT] = Tr(S_EV_LOGOFF); break;
    case 4647: c[DC_EVENT] = Tr(S_EV_LOGOFF_USER); break;
    case 4625: c[DC_EVENT] = Tr(S_EV_FAIL); break;
    case 4720: c[DC_EVENT] = Tr(S_EV_CREATED); break;
    case 4722: c[DC_EVENT] = Tr(S_EV_ENABLED); break;
    case 4725: c[DC_EVENT] = Tr(S_EV_DISABLED); break;
    case 4726: c[DC_EVENT] = Tr(S_EV_DELETED); break;
    case 4723: c[DC_EVENT] = Tr(S_EV_PWDSELF); break;
    case 4724: c[DC_EVENT] = Tr(S_EV_PWDRESET); break;
    case 4738: c[DC_EVENT] = Tr(S_EV_CHANGED); break;
    case 4740: c[DC_EVENT] = Tr(S_EV_LOCKED); break;
    case 4767: c[DC_EVENT] = Tr(S_EV_UNLOCKED); break;
    case 4781: c[DC_EVENT] = Tr(S_EV_RENAMED); break;
    }
    if (e.logonType >= 0) c[DC_LTYPE] = LogonTypeName(e.logonType);
    c[DC_ORIGIN] = OriginName(e);
    // управление учёткой — кто инициировал; имя встроенной службы показываем по-английски, если Force EN
    if (e.logonType < 0 && !e.subject.empty()) c[DC_ORIGIN] = DisplayNameOf(e.subject);
    c[DC_IP] = IpMeaningful(e.ip) ? e.ip : L"";
    c[DC_WS] = (e.workstation == L"-") ? L"" : e.workstation;
    size_t sl = e.process.find_last_of(L"\\/");
    c[DC_PROC] = (e.process == L"-") ? L"" : (sl == std::wstring::npos ? e.process : e.process.substr(sl + 1));
    if (e.hasDuration) c[DC_DUR] = FormatDuration(e.durationSec);
    if (e.id == 4625) c[DC_DETAILS] = FailureReason(e);
    else if (e.id == 4781) c[DC_DETAILS] = Fmt(S_ACCT_FROM_TO, e.oldName.c_str(), e.newName.c_str());
    else if (!e.logonId.empty()) c[DC_DETAILS] = Fmt(S_SESSION_ID, e.logonId.c_str());
}

// ---------- сохранение настроек «на лету» ----------
static void SaveState(DState* s) {
    WINDOWPLACEMENT wp = {sizeof(wp)};
    if (!GetWindowPlacement(s->hwnd, &wp)) return;
    IniBatch b;
    b.Add(L"x", wp.rcNormalPosition.left);
    b.Add(L"y", wp.rcNormalPosition.top);
    b.Add(L"w", wp.rcNormalPosition.right - wp.rcNormalPosition.left);
    b.Add(L"h", wp.rcNormalPosition.bottom - wp.rcNormalPosition.top);
    b.Add(L"max", (wp.showCmd == SW_SHOWMAXIMIZED || (wp.flags & WPF_RESTORETOMAXIMIZED)) ? 1 : 0);
    b.Add(L"sortcol", s->sortCol);
    b.Add(L"sortasc", s->sortAsc ? 1 : 0);
    for (int i = 0; i < 5; ++i) {
        wchar_t k[16]; swprintf(k, 16, L"f%d", i);
        b.Add(k, (int)(SendMessageW(s->chk[i], BM_GETCHECK, 0, 0) == BST_CHECKED));
    }
    for (int i = 0; i < DC_COUNT; ++i) {
        wchar_t k[16]; swprintf(k, 16, L"cw%d", i);
        b.Add(k, ListView_GetColumnWidth(s->list, i));
    }
    b.Commit(kSec);
}

static void ScheduleSave(DState* s) { SetTimer(s->hwnd, TIMER_SAVE, 400, nullptr); }

// ---------- представление ----------
static int Cmp64(ULONGLONG a, ULONGLONG b) { return a < b ? -1 : (a > b ? 1 : 0); }

static int CALLBACK CmpDetail(LPARAM a, LPARAM b, LPARAM p) {
    DState* s = reinterpret_cast<DState*>(p);
    const LogEvent& x = s->events[a];
    const LogEvent& y = s->events[b];
    int r;
    if (s->sortCol == DC_TIME) r = Cmp64(x.ft, y.ft);
    else if (s->sortCol == DC_DUR) r = Cmp64(x.hasDuration ? x.durationSec + 1 : 0, y.hasDuration ? y.durationSec + 1 : 0);
    else r = _wcsicmp(s->cells[a][s->sortCol].c_str(), s->cells[b][s->sortCol].c_str());
    return s->sortAsc ? r : -r;
}

static void UpdateStatus(DState* s, size_t shown) {
    std::wstring t;
    if (s->loading) {
        t = Fmt(S_ST_LOADING, (unsigned)s->progress);
    } else if (s->error == ERROR_ACCESS_DENIED) {
        t = Tr(S_ST_ERR_ACCESS);
    } else if (s->error) {
        t = Fmt(S_ST_ERR_GENERIC, (unsigned long)s->error);
    } else if (s->events.empty()) {
        t = Tr(S_ST_EMPTY);
    } else {
        t = Fmt(S_ST_DONE, (unsigned)shown, (unsigned)s->events.size());
        if (s->truncated) t += Fmt(S_ST_TRUNC, (unsigned)s->events.size());
    }
    if (!s->loading && s->audit.ok) {
        if (!s->audit.logonSuccess || !s->audit.logoffSuccess) t += L"  |  " + std::wstring(Tr(S_AU_LOGON_OFF));
        else if (!s->audit.logonFailure) t += L"  |  " + std::wstring(Tr(S_AU_FAIL_OFF));
    }
    SetWindowTextW(s->status, t.c_str());
}

static void Repopulate(DState* s) {
    bool fLogon = SendMessageW(s->chk[0], BM_GETCHECK, 0, 0) == BST_CHECKED;
    bool fLogoff = SendMessageW(s->chk[1], BM_GETCHECK, 0, 0) == BST_CHECKED;
    bool fFail = SendMessageW(s->chk[2], BM_GETCHECK, 0, 0) == BST_CHECKED;
    bool hideNet = SendMessageW(s->chk[3], BM_GETCHECK, 0, 0) == BST_CHECKED;
    bool fAcct = SendMessageW(s->chk[4], BM_GETCHECK, 0, 0) == BST_CHECKED;
    SendMessageW(s->list, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(s->list);
    size_t shown = 0;
    for (size_t i = 0; i < s->events.size(); ++i) {
        const LogEvent& e = s->events[i];
        bool acct = e.id == 4720 || e.id == 4722 || e.id == 4723 || e.id == 4724 || e.id == 4725 ||
                    e.id == 4726 || e.id == 4738 || e.id == 4740 || e.id == 4767 || e.id == 4781;
        bool ok = (e.id == 4624 && fLogon) || ((e.id == 4634 || e.id == 4647) && fLogoff) ||
                  (e.id == 4625 && fFail) || (acct && fAcct);
        if (ok && hideNet && e.logonType == 3) ok = false;
        if (!ok) continue;
        LVITEMW it = {};
        it.mask = LVIF_TEXT | LVIF_PARAM;
        it.iItem = (int)shown;
        it.pszText = const_cast<wchar_t*>(s->cells[i][0].c_str());
        it.lParam = (LPARAM)i;
        int idx = (int)SendMessageW(s->list, LVM_INSERTITEMW, 0, (LPARAM)&it);
        for (int c = 1; c < DC_COUNT; ++c) {
            LVITEMW sub = {};
            sub.iSubItem = c;
            sub.pszText = const_cast<wchar_t*>(s->cells[i][c].c_str());
            SendMessageW(s->list, LVM_SETITEMTEXTW, idx, (LPARAM)&sub);
        }
        ++shown;
    }
    ListView_SortItems(s->list, CmpDetail, (LPARAM)s);
    SendMessageW(s->list, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(s->list, nullptr, TRUE);
    UpdateStatus(s, shown);
}

static void RefreshAudit(DState* s) {
    s->audit = QueryAuditState();
    bool need = s->audit.ok && (!s->audit.logonSuccess || !s->audit.logonFailure || !s->audit.logoffSuccess);
    ShowWindow(s->btnAudit, need ? SW_SHOW : SW_HIDE);
}

// ---------- фоновая загрузка ----------
static DWORD WINAPI Worker(LPVOID p) {
    Ctx* c = reinterpret_cast<Ctx*>(p);
    LoadResult* r = new LoadResult;
    QueryUserEvents(c->user, &c->cancel, c->hwnd, WM_APP_PROGRESS, (WPARAM)c->serial, *r);
    if (c->cancel || !PostMessageW(c->hwnd, WM_APP_DONE, (WPARAM)c->serial, (LPARAM)r)) delete r;
    Release(c);
    return 0;
}

static void StartLoad(DState* s) {
    if (s->ctx) { InterlockedExchange(&s->ctx->cancel, 1); Release(s->ctx); s->ctx = nullptr; }
    Ctx* c = new Ctx;
    c->hwnd = s->hwnd;
    c->user = s->user.name;
    c->serial = ++s->serial;
    s->ctx = c;
    s->loading = true;
    s->error = 0;
    s->progress = 0;
    s->truncated = false;
    s->events.clear();
    s->cells.clear();
    Repopulate(s);
    HANDLE th = CreateThread(nullptr, 0, Worker, c, 0, nullptr);
    if (th) CloseHandle(th);
    else { Release(c); s->loading = false; s->error = GetLastError(); UpdateStatus(s, 0); }
}

// ---------- раскладка ----------
static int TextWidth(HWND h, const wchar_t* t) {
    HDC dc = GetDC(h);
    HFONT o = (HFONT)SelectObject(dc, g_font);
    SIZE sz = {};
    GetTextExtentPoint32W(dc, t, (int)wcslen(t), &sz);
    SelectObject(dc, o);
    ReleaseDC(h, dc);
    return sz.cx;
}

static void Layout(DState* s) {
    if (!s->list) return;
    RECT rc;
    GetClientRect(s->hwnd, &rc);
    HDC dc = GetDC(s->hwnd);
    HFONT o = (HFONT)SelectObject(dc, g_font);
    TEXTMETRICW tm;
    GetTextMetricsW(dc, &tm);
    SelectObject(dc, o);
    ReleaseDC(s->hwnd, dc);
    int lh = tm.tmHeight, pad = 8, y = pad;
    int infoH = lh * s->infoLines + 4;
    MoveWindow(s->info, pad, y, rc.right - 2 * pad, infoH, TRUE);
    y += infoH + pad;
    int rowH = lh + 10, x = pad;
    for (int i = 0; i < 4; ++i) {
        int w = TextWidth(s->hwnd, Tr(kChkIds[i])) + 28;
        MoveWindow(s->chk[i], x, y, w, rowH, TRUE);
        x += w + 6;
    }
    int wr = TextWidth(s->hwnd, Tr(S_DET_REFRESH)) + 28;
    int wa = TextWidth(s->hwnd, Tr(S_DET_ENABLE_AUDIT)) + 28;
    int xr = rc.right - pad - wr;
    MoveWindow(s->btnRefresh, xr, y, wr, rowH, TRUE);
    MoveWindow(s->btnAudit, xr - 6 - wa, y, wa, rowH, TRUE);
    y += rowH + pad;
    int sh = lh + 8;
    MoveWindow(s->status, pad, rc.bottom - sh - 4, rc.right - 2 * pad, sh, TRUE);
    MoveWindow(s->list, 0, y, rc.right, std::max(0, (int)rc.bottom - sh - 8 - y), TRUE);
}

static std::wstring BuildInfo(const UserInfo& u, const std::wstring& sessionLine, int& lines) {
    std::wstring t = u.name;
    if (!u.fullName.empty()) t += L"  (" + u.fullName + L")";
    t += L"\r\n" + std::wstring(Tr(S_INF_STATE)) + L": " + AccountStateText(u.flags) + L"     " +
         Tr(S_INF_LASTLOGON) + L": " + (u.lastLogonFt ? FormatFileTime(u.lastLogonFt) : std::wstring(Tr(S_NEVER)));
    std::wstring cr = u.createdFt ? FormatFileTime(u.createdFt) : std::wstring(Tr(S_CR_UNKNOWN));
    if (u.createdFt && u.createdSrc != CS_NONE)
        cr += std::wstring(L" (") + Tr(u.createdSrc == CS_EVENT ? S_CR_EVENT : S_CR_PROFILE) + L")";
    t += L"\r\n" + std::wstring(Tr(S_INF_CREATED)) + L": " + cr;
    std::wstring g;
    for (size_t i = 0; i < u.groups.size(); ++i) { if (i) g += L", "; g += DisplayNameOf(u.groups[i]); }
    t += L"\r\n" + std::wstring(Tr(S_INF_GROUPS)) + L": " + (g.empty() ? std::wstring(Tr(S_DASH)) : g);
    t += L"\r\n" + std::wstring(Tr(S_INF_SESSION)) + L": " + sessionLine;
    lines = 5;
    // «как давно ставили пароль» берём из usri3_password_age: это секунды с последней смены
    ULONGLONG now = 0;
    GetSystemTimeAsFileTime(reinterpret_cast<FILETIME*>(&now));
    ULONGLONG set = now - (ULONGLONG)u.passwordAgeSec * 10000000ULL;
    t += L"\r\n" + Fmt(S_ACCT_PWDSET, FormatFileTime(set).c_str());
    ++lines;
    t += L"\r\n" + std::wstring(Tr(S_COL_HIDDEN)) + L": " +
         (HiddenOf(QueryHideValue(u.name)) ? std::wstring(Tr(S_TXT_YES)) : std::wstring(Tr(S_TXT_DASH)));
    ++lines;
    t += L"\r\n" + AutoLogonLine(u.name);
    ++lines;
    if (!u.comment.empty()) { t += L"\r\n" + std::wstring(Tr(S_INF_COMMENT)) + L": " + u.comment; ++lines; }
    return t;
}

static LRESULT CALLBACK DetailProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    DState* s = reinterpret_cast<DState*>(GetWindowLongPtrW(h, GWLP_USERDATA));
    switch (msg) {
    case WM_CREATE: {
        s = reinterpret_cast<DState*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        SetWindowLongPtrW(h, GWLP_USERDATA, (LONG_PTR)s);
        s->hwnd = h;
        HINSTANCE hi = GetModuleHandleW(nullptr);
        s->info = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_LEFT, 0, 0, 10, 10, h, nullptr, hi, nullptr);
        for (int i = 0; i < 4; ++i) {
            wchar_t k[16]; swprintf(k, 16, L"f%d", i);
            s->chk[i] = CreateWindowExW(0, L"BUTTON", Tr(kChkIds[i]), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                                        0, 0, 10, 10, h, (HMENU)(INT_PTR)(ID_CHK0 + i), hi, nullptr);
            SendMessageW(s->chk[i], BM_SETCHECK, IniGetInt(kSec, k, kChkDef[i]) ? BST_CHECKED : BST_UNCHECKED, 0);
        }
        s->btnRefresh = CreateWindowExW(0, L"BUTTON", Tr(S_DET_REFRESH), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                        0, 0, 10, 10, h, (HMENU)(INT_PTR)ID_REFRESH, hi, nullptr);
        s->btnAudit = CreateWindowExW(0, L"BUTTON", Tr(S_DET_ENABLE_AUDIT), WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
                                      0, 0, 10, 10, h, (HMENU)(INT_PTR)ID_AUDIT, hi, nullptr);
        s->status = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_LEFT | SS_ENDELLIPSIS, 0, 0, 10, 10, h, nullptr, hi, nullptr);
        s->list = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                                  WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT | LVS_SHOWSELALWAYS | LVS_SINGLESEL,
                                  0, 0, 10, 10, h, nullptr, hi, nullptr);
        ListView_SetExtendedListViewStyle(s->list, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
        for (int c = 0; c < DC_COUNT; ++c) {
            wchar_t k[16]; swprintf(k, 16, L"cw%d", c);
            LVCOLUMNW col = {};
            col.mask = LVCF_TEXT | LVCF_WIDTH;
            col.pszText = const_cast<wchar_t*>(Tr(kColIds[c]));
            col.cx = IniGetInt(kSec, k, kColW[c]);
            if (col.cx < 20) col.cx = kColW[c];
            SendMessageW(s->list, LVM_INSERTCOLUMNW, c, (LPARAM)&col);
        }
        for (HWND c : {s->info, s->btnRefresh, s->btnAudit, s->status, s->list, s->chk[0], s->chk[1], s->chk[2], s->chk[3], s->chk[4]})
            SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE);
        s->sortCol = IniGetInt(kSec, L"sortcol", DC_TIME);
        if (s->sortCol < 0 || s->sortCol >= DC_COUNT) s->sortCol = DC_TIME;
        s->sortAsc = IniGetInt(kSec, L"sortasc", 0) != 0;
        SetWindowTextW(s->info, s->infoText.c_str());
        return 0;
    }
    case WM_SIZE:
        if (s) { Layout(s); if (wp != SIZE_MINIMIZED) ScheduleSave(s); }
        return 0;
    case WM_MOVE:
        if (s) ScheduleSave(s);
        return 0;
    case WM_GETMINMAXINFO:
        reinterpret_cast<MINMAXINFO*>(lp)->ptMinTrackSize = {640, 380};
        return 0;
    case WM_TIMER:
        if (wp == TIMER_SAVE && s) { KillTimer(h, TIMER_SAVE); SaveState(s); }
        return 0;
    case WM_SETFOCUS:
        if (s && s->list) SetFocus(s->list);
        return 0;
    case WM_COMMAND:
        if (!s) return 0;
        if (LOWORD(wp) >= ID_CHK0 && LOWORD(wp) < ID_CHK0 + 5) { Repopulate(s); ScheduleSave(s); }
        else if (LOWORD(wp) == IDCANCEL) DestroyWindow(h);   // Esc закрывает окно
        else if (LOWORD(wp) == ID_REFRESH) { RefreshAudit(s); StartLoad(s); }
        else if (LOWORD(wp) == ID_AUDIT) {
            if (MessageBoxW(h, Tr(S_AU_CONFIRM), Tr(S_APP_TITLE), MB_YESNO | MB_ICONQUESTION) == IDYES) {
                DWORD err = 0;
                if (!EnableLogonAudit(err))
                    MessageBoxW(h, Fmt(S_AU_FAIL, (unsigned long)err).c_str(), Tr(S_ERR_TITLE), MB_ICONERROR);
                RefreshAudit(s);
                UpdateStatus(s, (size_t)ListView_GetItemCount(s->list));
            }
        }
        return 0;
    case WM_NOTIFY: {
        NMHDR* n = reinterpret_cast<NMHDR*>(lp);
        if (!s) return 0;
        if (n->hwndFrom == s->list && n->code == LVN_COLUMNCLICK) {
            int c = reinterpret_cast<NMLISTVIEW*>(lp)->iSubItem;
            if (c == s->sortCol) s->sortAsc = !s->sortAsc; else { s->sortCol = c; s->sortAsc = (c != DC_TIME); }
            ListView_SortItems(s->list, CmpDetail, (LPARAM)s);
            ScheduleSave(s);
        } else if (n->hwndFrom == ListView_GetHeader(s->list) &&
                   (n->code == HDN_ENDTRACKW || n->code == HDN_ITEMCHANGEDW || n->code == HDN_DIVIDERDBLCLICKW)) {
            ScheduleSave(s);
        }
        return 0;
    }
    case WM_APP_PROGRESS:
        if (s && (int)wp == s->serial && s->loading) {
            s->progress = (size_t)lp;
            UpdateStatus(s, 0);
        }
        return 0;
    case WM_APP_DONE: {
        LoadResult* r = reinterpret_cast<LoadResult*>(lp);
        if (!s || (int)wp != s->serial) { delete r; return 0; }
        s->events = std::move(r->events);
        s->error = r->error;
        s->truncated = r->truncated;
        delete r;
        s->cells.assign(s->events.size(), {});
        for (size_t i = 0; i < s->events.size(); ++i) BuildCells(s->events[i], s->cells[i]);
        s->loading = false;
        RefreshAudit(s);
        Repopulate(s);
        return 0;
    }
    case WM_CLOSE:
        DestroyWindow(h);
        return 0;
    case WM_DESTROY:
        if (s) {
            KillTimer(h, TIMER_SAVE);
            SaveState(s);
            if (s->ctx) { InterlockedExchange(&s->ctx->cancel, 1); Release(s->ctx); s->ctx = nullptr; }
        }
        --g_open;
        return 0;
    case WM_NCDESTROY:
        delete s;
        SetWindowLongPtrW(h, GWLP_USERDATA, 0);
        break;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

void OpenUserDetail(HWND owner, const UserInfo& user, const std::wstring& sessionLine) {
    static bool reg = false;
    HINSTANCE hi = GetModuleHandleW(nullptr);
    if (!reg) {
        WNDCLASSEXW wc = {};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = DetailProc;
        wc.hInstance = hi;
        wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
        wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
        wc.lpszClassName = kClass;
        wc.hIcon = AppIcon(FALSE);
    wc.hIconSm = AppIcon(TRUE);
        RegisterClassExW(&wc);
        reg = true;
    }
    DState* s = new DState;
    s->user = user;
    int lines = 1;
    s->infoText = BuildInfo(user, sessionLine, lines);
    s->infoLines = lines;

    int x = IniGetInt(kSec, L"x", 0x7FFFFFFF), y = IniGetInt(kSec, L"y", 0x7FFFFFFF);
    int w = IniGetInt(kSec, L"w", 0), hgt = IniGetInt(kSec, L"h", 0);
    if (w < 400 || hgt < 250) { w = 1000; hgt = 540; x = y = CW_USEDEFAULT; }
    else {
        RECT r = {x, y, x + w, y + hgt};
        if (x == 0x7FFFFFFF || !RectVisible(r)) x = y = CW_USEDEFAULT;
    }
    if (x != CW_USEDEFAULT) { x += g_open * 24; y += g_open * 24; }
    ++g_open;
    HWND wnd = CreateWindowExW(0, kClass, Fmt(S_DET_TITLE, user.name.c_str()).c_str(), WS_OVERLAPPEDWINDOW,
                               x, y, w, hgt, owner, nullptr, hi, s);
    if (!wnd) { --g_open; delete s; return; }
    Layout(s);
    ShowWindow(wnd, IniGetInt(kSec, L"max", 0) ? SW_SHOWMAXIMIZED : SW_SHOW);
    UpdateWindow(wnd);
    RefreshAudit(s);
    StartLoad(s);
}
