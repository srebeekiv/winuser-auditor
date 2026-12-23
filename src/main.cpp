// WinUser Auditor — портабл GUI для просмотра и аудита локальных учётных записей Windows.
// Чистый Win32 API: без .NET, без VC++ Redist. Цель: Windows Vista … Windows 11 / Server.
#include <windows.h>
#include <commctrl.h>
#include <lm.h>
#include <wtsapi32.h>
#include <shellapi.h>   // ShellExecuteW для системных оснасток
#include <algorithm>
#include <string>
#include <vector>
#include "common.h"
#include "users.h"
#include "detail.h"
#include "events.h"
#include "created.h"
#include "hide.h"
#include "autologon.h"
#include "props.h"
#include "newuser.h"
#include "aldlg.h"
#include "apply.h"
#include "patch.h"
#include "forcelang.h"
#include "runas.h"
#include "uilang.h"
#include "res.h"
#include "wellknown.h"

#define WM_APP_CREATED (WM_APP + 5)

enum Col { C_NAME, C_FULL, C_ACCT, C_CREATED, C_SESSION, C_LOGON, C_IDLE, C_LASTLOGON, C_GROUPS, C_COMMENT,
           C_HIDDEN, C_AUTOLOG, C_COUNT };
static const int kColVersion = 3;   // меняем при изменении состава колонок: сбрасывает сохранённые cw*/co*
static const StrId kColIds[C_COUNT] = {S_COL_NAME, S_COL_FULL, S_COL_ACCT, S_COL_CREATED, S_COL_SESSION,
                                       S_COL_LOGON, S_COL_IDLE, S_COL_LASTLOGON, S_COL_GROUPS, S_COL_COMMENT,
                                       S_COL_HIDDEN, S_COL_AUTOLOG};
static const int kColWidths[C_COUNT] = {130, 140, 110, 140, 90, 140, 90, 140, 220, 200, 70, 90};

struct Row {
    UserInfo u;
    std::wstring cell[C_COUNT];
    std::wstring sessionLine;
    ULONGLONG logonKey = 0, idleKey = 0, lastKey = 0, createdKey = 0;
};

HFONT g_font = nullptr;

HICON AppIcon(BOOL small) {
    int cx = GetSystemMetrics(small ? SM_CXSMICON : SM_CXICON);
    HINSTANCE hi = GetModuleHandleW(nullptr);
    HICON ic = (HICON)LoadImageW(hi, MAKEINTRESOURCEW(IDI_APPICON), IMAGE_ICON, cx, cx, LR_SHARED | LR_DEFAULTCOLOR);
    if (!ic) ic = LoadIconW(hi, MAKEINTRESOURCEW(IDI_APPICON));          // 32x32 из группы
    if (!ic) ic = (HICON)LoadImageW(nullptr, IDI_APPLICATION, IMAGE_ICON, cx, cx, LR_SHARED | LR_DEFAULTCOLOR);
    return ic;
}
static HWND g_wnd, g_list, g_status;
static HWND g_btnRefresh, g_btnNew, g_cbEn, g_tip;

// Заголовок окна не переводится: по нему находят программу в списке задач и в скриптах.
static const wchar_t kWindowTitle[] = L"Winuser-Auditor";

// Кнопки системных оснасток: label — подпись (не переводится, это имена оснасток), target —
// файл в System32, shell-глагол shell:::{...} или маркер папки автозапуска, host — процесс-
// оболочка. Оболочку запускаем напрямую, а не через ShellExecute: ассоциация .cpl/.msc в
// реестре под поднятыми правами и под WOW64 даёт SE_ERR_NOASSOC. lang = TRUE означает, что
// оснастку имеет смысл переводить на английский хуком (mmc/control); для explorer это бессмысленно:
// строки shell берутся из пользовательского списка языков, а окно часто открывается в уже
// работающем процессе explorer.
struct Snap {
    const wchar_t* label; const wchar_t* target; const wchar_t* host; BOOL lang; StrId tip; HWND btn;
    // Запуск при включённой Force EN: control.exe отдаёт .cpl дальше (окно строит уже работающий
    // explorer или другой процесс), и хук в control.exe до окна не доходит. Поэтому для .cpl при
    // Force EN хост и цель подменяются на те, чьё окно живёт в процессе, куда мы внедряемся.
    const wchar_t* altHost; const wchar_t* altTarget;
};
// «Все элементы панели управления» одним списком, без категории — тот же способ, что и в
// ярлыках из документации: глагол shell:::{21EC2020-3AEA-1069-A2DD-08002B30309D}.
static const wchar_t kCpAllItems[] = L"shell:::{21EC2020-3AEA-1069-A2DD-08002B30309D}";
static Snap g_snaps[] = {
    {L"gpedit.msc",      L"gpedit.msc",      L"mmc.exe",     TRUE,  S_TIP_GPEDIT,    nullptr},
    {L"compmgmt.msc",    L"compmgmt.msc",    L"mmc.exe",     TRUE,  S_TIP_COMPMGMT,  nullptr},
    {L"secpol.msc",      L"secpol.msc",      L"mmc.exe",     TRUE,  S_TIP_SECPOL,    nullptr},
    {L"sysdm.cpl",       L"sysdm.cpl",       L"control.exe", TRUE,  S_TIP_SYSDM,     nullptr},
    {L"appwiz.cpl",      L"appwiz.cpl",      L"control.exe", TRUE,  S_TIP_APPWIZ,    nullptr, L"explorer.exe", L"shell:::{26EE0668-A00A-44D7-9371-BEB064C98683}\\8\\::{7b81be6a-ce2b-4676-a29e-eb907a5126c0}"},
    {L"ncpa.cpl",        L"ncpa.cpl",        L"control.exe", TRUE,  S_TIP_NCPA,      nullptr, L"explorer.exe", L"shell:::{26EE0668-A00A-44D7-9371-BEB064C98683}\\3\\::{7007ACC7-3202-11D1-AAD2-00805FC1270E}"},
    {L"FireWall",        L"wf.msc",          L"mmc.exe",     TRUE,  S_TIP_WF,        nullptr},
    {L"Control panel",   kCpAllItems,        L"explorer.exe", TRUE,  S_TIP_CP,        nullptr},
    {L"AStart",          L"@startup",        L"explorer.exe", TRUE,  S_TIP_ASTART,    nullptr},
    {L"AStart - all",    L"@commonstartup",  L"explorer.exe", TRUE,  S_TIP_ASTART_ALL, nullptr},
    {L"CMD",             L"@cmd",            L"cmd.exe",     FALSE, S_TIP_CMD,        nullptr},
    {L"",                L"@restorelang",    L"",            FALSE, S_TIP_RESTORE_LANG, nullptr}   // подпись — SnapLabel()
};
static const int kSnapCount = int(sizeof(g_snaps) / sizeof(g_snaps[0]));
// подпись кнопки; у «Вернуть язык» она переводимая, у остальных — имя утилиты
static const wchar_t* SnapLabel(const Snap& s) {
    return lstrcmpW(s.target, L"@restorelang") == 0 ? Tr(S_BTN_RESTORE_LANG) : s.label;
}
static std::vector<Row> g_rows;
static std::vector<std::wstring> g_hidden;   // имена с UserList = 0 (читаем один раз на обновление)
static std::wstring g_autoUser;              // учётная запись автологона, пусто = выключен
static bool g_forceEn = false;             // оснастки и имена встроенных групп по-английски
static int g_sortCol = C_NAME;
static bool g_sortAsc = true;

enum {
    IDM_REFRESH = 101, IDM_EXIT, IDM_ABOUT, IDM_DETAILS, IDM_PROPS, IDM_NEW, IDM_DELETE,
    IDM_HIDE, IDM_UNHIDE, IDM_AL, IDM_CMDAS, IDM_CODES, IDM_LANG_AUTO, IDM_LANG_RU, IDM_LANG_EN,
    IDM_ST_DISABLED, IDM_ST_NEVER, IDM_ST_LOCKED,
    BTN_REFRESH = 201, BTN_NEW = 202, BTN_FORCE_EN = 203, BTN_SNAP = 210,      // BTN_SNAP + i
    TIMER_SAVE = 1, TIMER_UILANG = 2, TIMER_CMDWATCH = 3
};
static const wchar_t* kSec = L"main";

// Способ Force EN: 1 — временная подмена языка пользователя в HKCU, 2 — хук в процесс оснастки,
// 3 — оба сразу (по умолчанию). Меняется в [ui] force_en_mode рядом с exe.
static int ForceMode() {
    const int v = IniGetInt(L"ui", L"force_en_mode", 3);
    return (v >= 1 && v <= 3) ? v : 3;
}
static const UINT kUiLangHoldMs = 10000;   // сколько держим en-US в HKCU после запуска

static std::wstring Join(const std::vector<std::wstring>& v, const wchar_t* sep) {
    std::wstring r;
    for (size_t i = 0; i < v.size(); ++i) { if (i) r += sep; r += v[i]; }
    return r;
}

static void BuildRows() {
    std::vector<UserInfo> users;
    std::vector<SessionInfo> sess;
    std::wstring err;
    g_rows.clear();
    if (!LoadUsers(users, err)) {
        MessageBoxW(g_wnd, err.c_str(), Tr(S_ERR_TITLE), MB_ICONERROR);
        return;
    }
    LoadSessions(sess);
    for (auto& u : users) {
        Row r;
        r.u = u;
        const SessionInfo* best = nullptr;   // предпочитаем активную сессию
        for (auto& s : sess) {
            if (_wcsicmp(s.user.c_str(), u.name.c_str()) != 0) continue;
            if (!best || (s.state == WTSActive && best->state != WTSActive)) best = &s;
        }
        bool hid = false;
        for (size_t k = 0; k < g_hidden.size(); ++k)
            if (!_wcsicmp(g_hidden[k].c_str(), u.name.c_str())) { hid = true; break; }
        r.cell[C_HIDDEN] = hid ? Tr(S_TXT_YES) : Tr(S_TXT_DASH);
        r.cell[C_AUTOLOG] = (!g_autoUser.empty() && !_wcsicmp(g_autoUser.c_str(), u.name.c_str()))
            ? Tr(S_TXT_YES) : Tr(S_TXT_DASH);
        r.cell[C_NAME] = u.name;
        r.cell[C_FULL] = u.fullName;
        r.cell[C_ACCT] = AccountStateText(u.flags);
        r.sessionLine = Tr(S_SES_NONE);
        if (best) {
            r.cell[C_SESSION] = SessionStateName(best->state);
            r.cell[C_LOGON] = FormatFileTime(best->logonFt);
            r.logonKey = best->logonFt;
            std::wstring idleText = Tr(S_DASH);
            if (best->lastInputFt && best->nowFt > best->lastInputFt) {
                ULONGLONG idle = (best->nowFt - best->lastInputFt) / 10000000ULL;
                r.idleKey = idle;
                r.cell[C_IDLE] = FormatDuration(idle);
                idleText = r.cell[C_IDLE];
            }
            r.sessionLine = Fmt(S_SES_LINE, r.cell[C_SESSION].c_str(), r.cell[C_LOGON].c_str(), idleText.c_str());
        }
        r.createdKey = u.createdFt;
        // «≈» — дата получена из времени создания профиля, точное значение даст журнал
        r.cell[C_CREATED] = u.createdFt
            ? std::wstring(u.createdSrc == CS_PROFILE ? L"≈ " : L"") + FormatFileTime(u.createdFt)
            : std::wstring(Tr(S_DASH));
        r.lastKey = u.lastLogonFt;
        r.cell[C_LASTLOGON] = u.lastLogonFt ? FormatFileTime(u.lastLogonFt) : std::wstring(Tr(S_NEVER));
        std::vector<std::wstring> g = u.groups;
        std::sort(g.begin(), g.end());
        if (EnglishNamesOn())
            for (size_t k = 0; k < g.size(); ++k) g[k] = DisplayNameOf(g[k]);   // только показ, имена API не меняются
        r.cell[C_GROUPS] = Join(g, L", ");
        r.cell[C_COMMENT] = u.comment;
        g_rows.push_back(r);
    }
}

static int Cmp64(ULONGLONG a, ULONGLONG b) { return a < b ? -1 : (a > b ? 1 : 0); }

static int CALLBACK CmpRows(LPARAM a, LPARAM b, LPARAM) {
    const Row& x = g_rows[a];
    const Row& y = g_rows[b];
    int r;
    switch (g_sortCol) {
    case C_LOGON:     r = Cmp64(x.logonKey, y.logonKey); break;
    case C_IDLE:      r = Cmp64(x.idleKey, y.idleKey); break;
    case C_LASTLOGON: r = Cmp64(x.lastKey, y.lastKey); break;
    case C_CREATED:   r = Cmp64(x.createdKey, y.createdKey); break;
    default:          r = _wcsicmp(x.cell[g_sortCol].c_str(), y.cell[g_sortCol].c_str());
    }
    return g_sortAsc ? r : -r;
}

// ---------- дата создания: событие 4720 читается в рабочем потоке, чтобы не вешать интерфейс ----------
struct CreatedCtx {
    volatile LONG refs = 2;   // окно + поток
    volatile LONG cancel = 0;
    HWND hwnd = nullptr;
    int serial = 0;
    std::vector<AccountKey> wants;   // name уже в нижнем регистре
    CreatedFromLog res;
};
static void ReleaseCreated(CreatedCtx* c) { if (InterlockedDecrement(&c->refs) == 0) delete c; }
static CreatedCtx* g_cc = nullptr;
static int g_ccSerial = 0;

static DWORD WINAPI CreatedWorker(LPVOID p) {
    CreatedCtx* c = reinterpret_cast<CreatedCtx*>(p);
    LoadCreatedFromLog(c->wants, &c->cancel, c->res);
    if (!c->cancel) PostMessageW(c->hwnd, WM_APP_CREATED, (WPARAM)c->serial, 0);
    ReleaseCreated(c);
    return 0;
}

static void StartCreatedScan() {
    if (g_cc) { InterlockedExchange(&g_cc->cancel, 1); ReleaseCreated(g_cc); g_cc = nullptr; }
    CreatedCtx* c = new CreatedCtx;
    for (size_t i = 0; i < g_rows.size(); ++i) {
        AccountKey k;
        k.sid = g_rows[i].u.sid;
        k.name = g_rows[i].u.name;
        CharLowerBuffW(&k.name[0], (DWORD)k.name.size());
        if (!k.sid.empty() || !k.name.empty()) c->wants.push_back(k);
    }
    c->hwnd = g_wnd;
    c->serial = ++g_ccSerial;
    g_cc = c;
    HANDLE th = CreateThread(nullptr, 0, CreatedWorker, c, 0, nullptr);
    if (th) CloseHandle(th);
    else { ReleaseCreated(g_cc); g_cc = nullptr; }
}

static void ApplyCreated() {
    if (!g_cc) return;
    bool any = false;
    for (size_t i = 0; i < g_rows.size(); ++i) {
        Row& r = g_rows[i];
        ULONGLONG ft = g_cc->res.Lookup(r.u.sid, r.u.name);
        if (!ft || ft == r.u.createdFt) continue;
        r.u.createdFt = ft;
        r.u.createdSrc = CS_EVENT;
        r.cell[C_CREATED] = FormatFileTime(ft);
        r.createdKey = ft;
        any = true;
    }
    if (!any) return;
    SendMessageW(g_list, WM_SETREDRAW, FALSE, 0);
    int n = (int)SendMessageW(g_list, LVM_GETITEMCOUNT, 0, 0);
    for (int i = 0; i < n; ++i) {          // порядок в списке мог измениться сортировкой — идём через lParam
        LVITEMW it = {};
        it.mask = LVIF_PARAM;
        it.iItem = i;
        if (!SendMessageW(g_list, LVM_GETITEMW, 0, (LPARAM)&it)) continue;
        size_t ri = (size_t)it.lParam;
        if (ri >= g_rows.size()) continue;
        LVITEMW s = {};
        s.iSubItem = C_CREATED;
        s.pszText = const_cast<wchar_t*>(g_rows[ri].cell[C_CREATED].c_str());
        SendMessageW(g_list, LVM_SETITEMTEXTW, (WPARAM)i, (LPARAM)&s);
    }
    if (g_sortCol == C_CREATED) ListView_SortItems(g_list, CmpRows, 0);
    SendMessageW(g_list, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(g_list, nullptr, TRUE);
}

static void Populate() {
    SendMessageW(g_list, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(g_list);
    for (size_t i = 0; i < g_rows.size(); ++i) {
        LVITEMW it = {};
        it.mask = LVIF_TEXT | LVIF_PARAM;
        it.iItem = (int)i;
        it.pszText = const_cast<wchar_t*>(g_rows[i].cell[0].c_str());
        it.lParam = (LPARAM)i;
        int idx = (int)SendMessageW(g_list, LVM_INSERTITEMW, 0, (LPARAM)&it);
        for (int c = 1; c < C_COUNT; ++c) {
            LVITEMW s = {};
            s.iSubItem = c;
            s.pszText = const_cast<wchar_t*>(g_rows[i].cell[c].c_str());
            SendMessageW(g_list, LVM_SETITEMTEXTW, idx, (LPARAM)&s);
        }
    }
    ListView_SortItems(g_list, CmpRows, 0);
    SendMessageW(g_list, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(g_list, nullptr, TRUE);
}

static void Refresh() {
    SetCursor(LoadCursor(nullptr, IDC_WAIT));
    g_hidden = HiddenAccounts();
    AutoLogonState al = QueryAutoLogon();
    g_autoUser = al.enabled ? al.user : L"";
    BuildRows();
    Populate();
    int online = 0;
    for (auto& r : g_rows) if (!r.cell[C_SESSION].empty()) ++online;
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    std::wstring now = FormatFileTime(((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime);
    SetWindowTextW(g_status, Fmt(S_STATUS_MAIN, (unsigned)g_rows.size(), online, now.c_str()).c_str());
    SetCursor(LoadCursor(nullptr, IDC_ARROW));
    StartCreatedScan();
}

// ---------- настройки «на лету» ----------
static void SaveMain() {
    WINDOWPLACEMENT wp = {sizeof(wp)};
    if (!GetWindowPlacement(g_wnd, &wp)) return;
    IniBatch b;
    b.Add(L"x", wp.rcNormalPosition.left);
    b.Add(L"y", wp.rcNormalPosition.top);
    b.Add(L"w", wp.rcNormalPosition.right - wp.rcNormalPosition.left);
    b.Add(L"h", wp.rcNormalPosition.bottom - wp.rcNormalPosition.top);
    b.Add(L"max", (wp.showCmd == SW_SHOWMAXIMIZED || (wp.flags & WPF_RESTORETOMAXIMIZED)) ? 1 : 0);
    b.Add(L"ver", kColVersion);
    b.Add(L"sortcol", g_sortCol);
    b.Add(L"sortasc", g_sortAsc ? 1 : 0);
    int order[C_COUNT];
    bool haveOrder = ListView_GetColumnOrderArray(g_list, C_COUNT, order) != 0;
    for (int i = 0; i < C_COUNT; ++i) {
        wchar_t k[16];
        swprintf(k, 16, L"cw%d", i);
        b.Add(k, ListView_GetColumnWidth(g_list, i));
        if (haveOrder) { swprintf(k, 16, L"co%d", i); b.Add(k, order[i]); }
    }
    b.Commit(kSec);
}

static void ScheduleSave() { SetTimer(g_wnd, TIMER_SAVE, 400, nullptr); }

static void LoadColumnState() {
    if (IniGetInt(kSec, L"ver", 1) < kColVersion) return;   // состав колонок изменился — сбрасываем вид
    for (int c = 0; c < C_COUNT; ++c) {
        wchar_t k[16];
        swprintf(k, 16, L"cw%d", c);
        int w = IniGetInt(kSec, k, 0);
        if (w >= 20 && w < 4000) ListView_SetColumnWidth(g_list, c, w);
    }
    int order[C_COUNT];
    bool seen[C_COUNT] = {};
    bool valid = true;
    for (int i = 0; i < C_COUNT && valid; ++i) {
        wchar_t k[16];
        swprintf(k, 16, L"co%d", i);
        order[i] = IniGetInt(kSec, k, -1);
        if (order[i] < 0 || order[i] >= C_COUNT || seen[order[i]]) valid = false;
        else seen[order[i]] = true;
    }
    if (valid) ListView_SetColumnOrderArray(g_list, C_COUNT, order);
    int sc = IniGetInt(kSec, L"sortcol", C_NAME);
    if (sc >= 0 && sc < C_COUNT) g_sortCol = sc;
    g_sortAsc = IniGetInt(kSec, L"sortasc", 1) != 0;
}

// ширина текста текущим шрифтом интерфейса (без привязки к окну: нужно и в WM_GETMINMAXINFO)
static int TextPx(const wchar_t* t) {
    HDC dc = GetDC(nullptr);
    HFONT old = g_font ? (HFONT)SelectObject(dc, g_font) : nullptr;
    SIZE sz = {};
    GetTextExtentPoint32W(dc, t, lstrlenW(t), &sz);
    if (old) SelectObject(dc, old);
    ReleaseDC(nullptr, dc);
    return sz.cx;
}

// ширина нижнего ряда кнопок: «Обновить», «Создать» и шесть оснасток
// Ширина всего нижнего ряда. Ряд умеет переноситься на вторую строку, поэтому минимальная
// ширина окна — примерно половина: иначе с десятью кнопками окно не влезало бы в 1024 px.
static int BarWidth() {
    int pad = 6, w = pad;
    w += TextPx(Tr(S_BTN_REFRESH)) + 24 + pad;
    w += TextPx(Tr(S_BTN_NEW)) + 24 + pad * 2;
    for (int i = 0; i < kSnapCount; ++i) w += TextPx(SnapLabel(g_snaps[i])) + 24 + pad;
    w += TextPx(L"Force EN") + 30 + pad;   // галка внизу тоже часть ряда
    const int total = w + pad;
    const int half = total / 2 + 80;
    return half < 760 ? 760 : half;
}

static void AddTip(HWND btn, const wchar_t* text) {
    if (!g_tip) return;
    TOOLINFOW ti = {};
    ti.cbSize = sizeof(ti);
    ti.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    ti.hwnd = g_wnd;
    ti.uId = (UINT_PTR)btn;
    ti.lpszText = const_cast<wchar_t*>(text);
    SendMessageW(g_tip, TTM_ADDTOOLW, 0, (LPARAM)&ti);
}

static HWND MkBtn(HWND h, const wchar_t* text, int id, HINSTANCE hi) {
    return CreateWindowExW(0, L"BUTTON", text, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                           0, 0, 10, 10, h, (HMENU)(INT_PTR)id, hi, nullptr);
}

// Нативная системная папка. У 32-битного процесса на x64 System32 перенаправляется в
// SysWOW64, а снап-ины и их 64-битные оболочки живут в настоящем System32: для WOW64
// там есть виртуальный alias SysNative (XP x64/Vista и новее).
// Корень Windows. GetWindowsDirectory на сервере терминальных сессий возвращает ПЕРСОНАЛЬНЫЙ
// каталог Windows пользователя (C:\Users\<name>\WINDOWS), где нет ни explorer.exe, ни mmc.exe,
// ни control.exe — оттуда и «Host program is missing» на Windows Server 2012. Берём системный
// каталог через GetSystemWindowsDirectory, затем %SystemRoot%, и только потом GetWindowsDirectory.
static const std::wstring& WinDir() {
    static std::wstring cached;
    if (!cached.empty()) return cached;
    wchar_t buf[MAX_PATH] = L"";
    UINT n = GetSystemWindowsDirectoryW(buf, MAX_PATH);
    if (!n || n >= MAX_PATH) n = GetEnvironmentVariableW(L"SystemRoot", buf, MAX_PATH);
    if (!n || n >= MAX_PATH) n = GetWindowsDirectoryW(buf, MAX_PATH);
    cached = (n && n < MAX_PATH) ? std::wstring(buf) : L"C:\\Windows";
    if (cached.back() != L'\\') cached += L'\\';
    return cached;
}

static const std::wstring& SysDir() {
    static std::wstring cached;
    if (!cached.empty()) return cached;
    std::wstring base = WinDir();
    if (!base.empty() && base.back() == L'\\') base.pop_back();
    BOOL wow = FALSE;
    typedef BOOL(WINAPI* IsWowFn)(HANDLE, PBOOL);
    IsWowFn isWow = reinterpret_cast<IsWowFn>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"),
                                                             "IsWow64Process"));
    if (isWow) isWow(GetCurrentProcess(), &wow);
    std::wstring dir = base + (wow ? L"\\SysNative\\" : L"\\System32\\");
    if (GetFileAttributesW((dir + L"mmc.exe").c_str()) == INVALID_FILE_ATTRIBUTES)
        dir = base + L"\\System32\\";
    cached = dir;
    return cached;
}

// System32 той же битности, что и наш exe: из 32-битного процесса на x64 путь «System32»
// виртуализуется в SysWOW64, и это ровно то, что нужно — внедриться можно только в процесс
// своего размера.
static std::wstring SysDirSame() {
    std::wstring base = WinDir();
    if (!base.empty() && base.back() == L'\\') base.pop_back();
    return base + L"\\System32\\";
}

// Папка автозапуска: сначала реестровые Shell Folders (профиль может быть перенаправлен,
// а %APPDATA% тогда врёт), потом переменные среды как резерв.
static std::wstring StartupFolder(bool common) {
    const wchar_t* val = common ? L"Common Startup" : L"Startup";
    wchar_t buf[MAX_PATH * 2] = L"";
    DWORD sz = sizeof(buf), typ = 0;
    if (RegGetValueW(common ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER,
                     L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders",
                     val, RRF_RT_REG_SZ, &typ, buf, &sz) == ERROR_SUCCESS && buf[0]) return buf;
    wchar_t base[MAX_PATH] = L"";
    if (!GetEnvironmentVariableW(common ? L"ProgramData" : L"APPDATA", base, MAX_PATH) || !base[0])
        return std::wstring();
    return std::wstring(base) + L"\\Microsoft\\Windows\\Start Menu\\Programs\\Startup";
}

// Один честный разговор за сеанс: дальше про недоступность английского говорит только
// строка состояния, иначе клики превратятся в череду окон.
static bool g_flTalked = false;

static void ForceEnTalk(const LangProbe& pr, const std::wstring& exe, const wchar_t* host,
                        const ForcedLaunch* r, bool atToggle) {
    if (!atToggle && g_flTalked) return;
    g_flTalked = true;
    std::wstring body;
    if (!pr.installed) body += std::wstring(Tr(S_FL_WHY_LANG)) + L"\r\n";
    if (!pr.folder) body += Fmt(S_FL_WHY_FOLDER, pr.folderPath.c_str()) + L"\r\n";
    else if (!pr.mui) body += Fmt(S_FL_WHY_MUI, pr.muiPath.c_str()) + L"\r\n";
    if (r) body += Fmt(S_FL_INJECT, r->stage ? r->stage : L"?", (unsigned long)r->err,
                       NetErrText(r->err).c_str()) + L"\r\n";
    if (!atToggle) body += Tr(S_FL_NOTE);
    const int our = int(sizeof(void*) == 8 ? 64 : 32);
    body += L"\r\n\r\n" + Fmt(S_FL_TECH, our, PeBitness(exe), exe.c_str(), HookFilePath().c_str());
    MessageBoxW(g_wnd, body.c_str(), Tr(S_FL_DIAG_TITLE), MB_OK | MB_ICONINFORMATION);
}

// Оболочка оснастки живёт не только в System32: explorer.exe лежит в корне %WINDIR%, а
// mmc.exe и control.exe — в System32 (у 32-битной сборки — в SysWOW64).
static std::wstring HostPath(const std::wstring& dir, const wchar_t* host) {
    const std::wstring a = dir + host, b = WinDir() + host;
    if (GetFileAttributesW(a.c_str()) != INVALID_FILE_ATTRIBUTES) return a;
    if (GetFileAttributesW(b.c_str()) != INVALID_FILE_ATTRIBUTES) return b;
    return a;   // несуществующий путь — его и покажем в сообщении
}

// Оснастка — отдельный процесс; её отсутствие (Home-редакции) не должно ронять программу
// ---- язык пользователя в HKCU: кто его держит ----
// Держат: таймер после запуска оснастки (g_snapHold) и живые окна CMD, которые запустили мы.
static bool g_snapHold = false;
static std::vector<HANDLE> g_cmdProcs;

static void MaybeRestoreLang() {
    if (g_snapHold || !g_cmdProcs.empty()) return;
    UiLangRestore();
}

static void DropCmdWatch() {
    for (size_t i = 0; i < g_cmdProcs.size(); ++i) CloseHandle(g_cmdProcs[i]);
    g_cmdProcs.clear();
    KillTimer(g_wnd, TIMER_CMDWATCH);
}

static void CmdWatchTick() {
    for (size_t i = 0; i < g_cmdProcs.size();) {
        if (WaitForSingleObject(g_cmdProcs[i], 0) == WAIT_OBJECT_0) {
            CloseHandle(g_cmdProcs[i]);
            g_cmdProcs.erase(g_cmdProcs.begin() + (long)i);
        } else {
            ++i;
        }
    }
    if (g_cmdProcs.empty()) { KillTimer(g_wnd, TIMER_CMDWATCH); MaybeRestoreLang(); }
}

// Кнопка «Вернуть язык»: сразу вернуть прежнее значение, ничего больше не держать.
static void ForceRestoreLang() {
    const bool was = UiLangActive();
    KillTimer(g_wnd, TIMER_UILANG);
    g_snapHold = false;
    DropCmdWatch();
    UiLangRestore();
    SetWindowTextW(g_status, Tr(was ? S_LANG_RESTORED : S_LANG_NOTHING));
}

// Кнопка «CMD»: cmd.exe от администратора (программа уже повышена). С Force EN en-US в HKCU держится,
// пока окно живо, — так английскими стартуют и утилиты внутри (ipconfig, netsh, sc ...).
static void RunCmdAdmin() {
    const std::wstring dir = SysDir();   // настоящий System32 (SysNative для 32-бит на x64)
    const std::wstring exe = HostPath(dir, L"cmd.exe");
    if (GetFileAttributesW(exe.c_str()) == INVALID_FILE_ATTRIBUTES) {
        MessageBoxW(g_wnd, Fmt(S_SNAP_MISSING_HOST, exe.c_str(), L"CMD").c_str(), Tr(S_ERR_TITLE), MB_ICONERROR);
        return;
    }
    bool regOk = false;
    if (g_forceEn) {
        DWORD rerr = 0;
        regOk = UiLangOverride(L"en-US", rerr);
        if (!regOk) SetWindowTextW(g_status, Fmt(S_SNAP_REG_FAIL, (unsigned long)rerr).c_str());
    }
    // каталог — профиль пользователя: SysNative в приглашении выглядел бы странно
    wchar_t prof[MAX_PATH];
    DWORD pn = GetEnvironmentVariableW(L"USERPROFILE", prof, MAX_PATH);
    const std::wstring cwd = (pn > 0 && pn < MAX_PATH) ? std::wstring(prof, pn) : WinDir();
    std::wstring cmd = L"\"" + exe + L"\"";
    std::wstring title = regOk ? L"CMD (Administrator) [EN]" : L"CMD (Administrator)";
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.lpTitle = &title[0];
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(exe.c_str(), &cmd[0], nullptr, nullptr, FALSE, CREATE_NEW_CONSOLE, nullptr, cwd.c_str(), &si, &pi)) {
        const DWORD e = GetLastError();
        MessageBoxW(g_wnd, Fmt(S_SNAP_FAIL, L"CMD", (unsigned long)e, NetErrText(e).c_str()).c_str(),
                    Tr(S_ERR_TITLE), MB_ICONERROR);
        if (regOk) MaybeRestoreLang();
        return;
    }
    CloseHandle(pi.hThread);
    if (regOk) {
        g_cmdProcs.push_back(pi.hProcess);   // следим: закрыли окно — возвращаем язык
        SetTimer(g_wnd, TIMER_CMDWATCH, 700, nullptr);
        SetWindowTextW(g_status, Tr(S_CMD_EN_STARTED));
    } else {
        CloseHandle(pi.hProcess);
        SetWindowTextW(g_status, Tr(S_CMD_PLAIN_STARTED));
    }
}

static void RunSnap(const Snap& sn) {
    if (lstrcmpW(sn.target, L"@cmd") == 0) { RunCmdAdmin(); return; }
    if (lstrcmpW(sn.target, L"@restorelang") == 0) { ForceRestoreLang(); return; }
    const bool alt = g_forceEn && sn.altHost != nullptr;
    const wchar_t* host = alt ? sn.altHost : sn.host;
    std::wstring target = alt ? sn.altTarget : sn.target;
    const bool raw = lstrcmpiW(host, L"rundll32.exe") == 0;   // target — готовые аргументы, не файл
    const bool verb = target.compare(0, 9, L"shell:::{") == 0;
    const bool startup = target == L"@startup" || target == L"@commonstartup";
    if (startup) {
        target = StartupFolder(target == L"@commonstartup");
        if (target.empty()) {
            MessageBoxW(g_wnd, Tr(S_SNAP_STARTUP_FAIL), Tr(S_ERR_TITLE), MB_ICONERROR);
            return;
        }
        if (GetFileAttributesW(target.c_str()) == INVALID_FILE_ATTRIBUTES)
            CreateDirectoryW(target.c_str(), nullptr);   // папку могли удалить — восстанавливаем
    }
    const bool injectable = sn.lang != FALSE;
    const std::wstring dir = (g_forceEn && injectable) ? SysDirSame() : SysDir();
    std::wstring exe = HostPath(dir, host), full = (verb || startup || raw) ? target : dir + target;
    if (GetFileAttributesW(exe.c_str()) == INVALID_FILE_ATTRIBUTES) {
        MessageBoxW(g_wnd, Fmt(S_SNAP_MISSING_HOST, exe.c_str(), sn.label).c_str(),
                    Tr(S_ERR_TITLE), MB_ICONERROR);
        return;
    }
    if (!verb && !raw && GetFileAttributesW(full.c_str()) == INVALID_FILE_ATTRIBUTES) {
        MessageBoxW(g_wnd, Fmt(S_SNAP_MISSING, sn.label, full.c_str()).c_str(),
                    Tr(S_ERR_TITLE), MB_ICONERROR);
        return;
    }
    // explorer капризен к кавычкам в глаголах shell:::, пути с пробелами ими защищаем
    std::wstring cmd = L"\"" + exe + L"\"" + ((verb || raw) ? L" " + target : L" \"" + full + L"\"");
    // Окно проводника при обычном запуске создаёт уже работающий shell-процесс; /separate просит
    // отдельный процесс только под это окно — он стартует уже с нужным языком.
    if (g_forceEn && injectable && (startup || verb) && lstrcmpiW(host, L"explorer.exe") == 0)
        cmd = L"\"" + exe + L"\" /separate," + (verb ? target : L"\"" + target + L"\"");
    // Force EN: способ 1 — язык пользователя в HKCU на время старта процессов; способ 2 — хук
    bool regOk = false;
    if (g_forceEn && injectable) {
        const int mode = ForceMode();
        if ((mode & 1) != 0) {
            DWORD rerr = 0;
            regOk = UiLangOverride(L"en-US", rerr);
            if (regOk) { g_snapHold = true; SetTimer(g_wnd, TIMER_UILANG, kUiLangHoldMs, nullptr); }   // повтор — продлевает
            else SetWindowTextW(g_status, Fmt(S_SNAP_REG_FAIL, (unsigned long)rerr).c_str());
        }
        if ((mode & 2) != 0) {
            // Пробуем всегда, не глядя на .mui хоста: решение принимает загрузчик MUI в дочернем процессе.
            const LangProbe pr = ProbeEn(dir, host);
            const ForcedLaunch r = RunForcedLang(exe, cmd, dir, L"en-US");
            if (!r.launched) {
                MessageBoxW(g_wnd, Fmt(S_SNAP_FAIL, sn.label, (unsigned long)r.err,
                                       NetErrText(r.err).c_str()).c_str(), Tr(S_ERR_TITLE), MB_ICONERROR);
                return;
            }
            const bool good = r.applied || regOk;
            SetWindowTextW(g_status,
                           good ? Fmt(S_SNAP_EN_OK, sn.label).c_str()
                                : Fmt(S_SNAP_EN_FAIL, r.stage ? r.stage : L"?", (unsigned long)r.err).c_str());
            if (!good) ForceEnTalk(pr, exe, host, &r, false);
            // explorer, control и rundll32 сразу выходят (отдали окно другому процессу) — это норма;
            // mmc должен остаться жить, его быстрый выход с ненулевым кодом — тревога
            if (r.exited && r.exitCode != 0 && lstrcmpiW(host, L"mmc.exe") == 0)
                MessageBoxW(g_wnd, Fmt(S_SNAP_DIED, sn.label, (unsigned long)r.exitCode, exe.c_str()).c_str(),
                            Tr(S_ERR_TITLE), MB_ICONWARNING);
            return;
        }
    }
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.wShowWindow = SW_SHOWNORMAL;
    si.dwFlags = STARTF_USESHOWWINDOW;
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(exe.c_str(), &cmd[0], nullptr, nullptr, FALSE, 0, nullptr, dir.c_str(), &si, &pi)) {
        DWORD e = GetLastError();
        MessageBoxW(g_wnd, Fmt(S_SNAP_FAIL, sn.label, (unsigned long)e, NetErrText(e).c_str()).c_str(),
                    Tr(S_ERR_TITLE), MB_ICONERROR);
        return;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (regOk) SetWindowTextW(g_status, Fmt(S_SNAP_EN_OK, sn.label).c_str());
}

// строка под курсором/выбранная — с учётом сортировки списка
static bool SelectedRow(int& rowIdx) {
    int i = ListView_GetNextItem(g_list, -1, LVNI_SELECTED);
    if (i < 0) return false;
    LVITEMW it = {};
    it.mask = LVIF_PARAM;
    it.iItem = i;
    if (!SendMessageW(g_list, LVM_GETITEMW, 0, (LPARAM)&it)) return false;
    if (it.lParam < 0 || (size_t)it.lParam >= g_rows.size()) return false;
    rowIdx = (int)it.lParam;
    return true;
}

static std::vector<int> SelectedRows() {
    std::vector<int> rows;
    for (int i = ListView_GetNextItem(g_list, -1, LVNI_SELECTED); i >= 0;
         i = ListView_GetNextItem(g_list, i, LVNI_SELECTED)) {
        LVITEMW it = {};
        it.mask = LVIF_PARAM;
        it.iItem = i;
        if (!SendMessageW(g_list, LVM_GETITEMW, 0, (LPARAM)&it)) continue;
        if (it.lParam >= 0 && (size_t)it.lParam < g_rows.size()) rows.push_back((int)it.lParam);
    }
    return rows;
}

// Пакетное «не показывать на экране входа» для выделения: отметка в UserList, по одной
// записи на учётку; сбой на части учёток не отменяет остальные.
static void SetHiddenForSelection(bool hide) {
    std::vector<int> rows = SelectedRows();
    if (rows.empty()) { SetWindowTextW(g_status, Tr(S_HID_NONE)); return; }
    int done = 0;
    DWORD last = 0;
    for (size_t i = 0; i < rows.size(); ++i) {
        const std::wstring& name = g_rows[rows[i]].u.name;
        DWORD err = 0;
        bool ok = hide ? SetHideHidden(name, err) : ClearHideValue(name, err);
        if (ok) ++done; else last = err;
    }
    std::wstring msg = done == (int)rows.size()
        ? Fmt(S_HID_DONE, done)
        : Fmt(S_HID_PART, done, (int)rows.size(), (int)rows.size() - done, (unsigned long)last);
    Refresh();
    SetWindowTextW(g_status, msg.c_str());
}

static void AutoLogonForSelection() {
    int ri = 0;
    if (!SelectedRow(ri)) { SetWindowTextW(g_status, Tr(S_NO_SELECTION)); return; }
    if (OpenAutoLogon(g_wnd, g_rows[ri].u.name)) Refresh();
}

// «CMD от имени этого»: пароль спрашивает собственный диалог (его можно запомнить — DPAPI)
static void CmdAsForSelection() {
    if (SelectedRows().size() > 1) { SetWindowTextW(g_status, Tr(S_CMD_ONE)); return; }
    int ri = 0;
    if (!SelectedRow(ri)) { SetWindowTextW(g_status, Tr(S_NO_SELECTION)); return; }
    const std::wstring user = g_rows[ri].u.name;
    // настоящий System32: путь уходит службе вторичного входа, у неё WOW64-перенаправления нет
    if (OpenRunAsCmd(g_wnd, user, WinDir() + L"System32\\"))
        SetWindowTextW(g_status, Fmt(S_CMD_STARTED, user.c_str()).c_str());
}

static void DeleteSelected() {
    if (SelectedRows().size() > 1) { SetWindowTextW(g_status, Tr(S_ONE_ONLY)); return; }
    int ri = 0;
    if (!SelectedRow(ri)) { SetWindowTextW(g_status, Tr(S_NO_SELECTION)); return; }
    const Row& r = g_rows[ri];
    std::wstring me = CurrentUserName();
    DeleteBlock b = DeleteBlocked(r.u.rid, !me.empty() && !_wcsicmp(me.c_str(), r.u.name.c_str()));
    if (b == DEL_BUILT_IN) { MessageBoxW(g_wnd, Tr(S_DEL_BUILT_IN), Tr(S_APP_TITLE), MB_OK | MB_ICONSTOP); return; }
    if (b == DEL_SELF) { MessageBoxW(g_wnd, Tr(S_DEL_SELF), Tr(S_APP_TITLE), MB_OK | MB_ICONSTOP); return; }
    std::wstring prof = ProfilePath(r.u.sid);      // удаляется учётка, папка профиля остаётся
    std::wstring q = Fmt(S_DEL_CONFIRM, r.u.name.c_str());
    if (UserIsAdmin(r.u.groups)) q += Tr(S_DEL_CONFIRM_RISK);
    if (MessageBoxW(g_wnd, q.c_str(), Tr(S_MENU_DELETE), MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES)
        return;
    DWORD err = 0;
    if (DeleteAccount(r.u.name, err)) {
        std::wstring done = Fmt(S_DEL_DONE, r.u.name.c_str());
        if (!prof.empty()) done += Fmt(S_DEL_PROFILE, prof.c_str());
        Refresh();
        SetWindowTextW(g_status, done.c_str());
        ScheduleSave();
    } else {
        MessageBoxW(g_wnd, Fmt(S_DEL_FAIL, NetErrText(err).c_str(), (unsigned long)err).c_str(),
                    Tr(S_ERR_TITLE), MB_ICONERROR);
    }
}

static void CreateNewUser() {
    std::vector<std::wstring> names;
    for (size_t i = 0; i < g_rows.size(); ++i) names.push_back(g_rows[i].u.name);
    std::wstring created;
    std::wstring msg;
    if (OpenNewUser(g_wnd, names, created)) msg = Fmt(S_NEW_CREATED, created.c_str());
    if (!msg.empty()) {
        Refresh();                       // иначе только что созданный пользователь уже виден в списке
        SetWindowTextW(g_status, msg.c_str());
        ScheduleSave();
    }
}

// Русский — если язык системы русский; всё остальное — английский
static int AutoLang() { return LOWORD(GetUserDefaultUILanguage()) == LANG_RUSSIAN ? 1 : 2; }

// Секция [ui] перезаписывается целиком (WritePrivateProfileSectionW), поэтому оба ключа
// — язык и Force EN — уходят одним батчем, иначе переключение языка стирало бы опцию.
static int g_langPref = 0;

static void SaveUi() {
    IniBatch b;
    b.Add(L"lang", g_langPref);
    b.Add(L"force_en", g_forceEn ? 1 : 0);
    b.Commit(L"ui");
}

static void SaveLangPref(int pref) {
    g_langPref = pref;
    SaveUi();
}

// Смена языка требует пересоздания всех окон: проще всего перезапустить себя.
// Новый процесс наследует поднятые права, так что UAC второй раз не спрашивает.
static void ChangeLang(int pref) {
    int resolved = pref == 0 ? AutoLang() : pref;
    if (resolved == CurLang()) { SaveLangPref(pref); return; }
    std::wstring q = Tr(S_LANG_RESTART);
    if (pref == 0) q += L"\r\n\r\n" + std::wstring(Tr(S_LANG_TIP_AUTO));
    const wchar_t* name = resolved == 1 ? Tr(S_LANG_RU) : Tr(S_LANG_EN);
    if (MessageBoxW(g_wnd, q.c_str(), Fmt(S_LANG_SET, name).c_str(), MB_YESNO | MB_ICONQUESTION) != IDYES)
        return;
    SaveLangPref(pref);
    wchar_t path[MAX_PATH * 2] = L"";
    GetModuleFileNameW(nullptr, path, (DWORD)(sizeof(path) / sizeof(path[0])));
    std::wstring cmd = L"\"" + std::wstring(path) + L"\"";
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.wShowWindow = SW_SHOWNORMAL;
    si.dwFlags = STARTF_USESHOWWINDOW;
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(path, &cmd[0], nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        DWORD e = GetLastError();
        MessageBoxW(g_wnd, Fmt(S_LANG_RESTART_NO, NetErrText(e).c_str(), (unsigned long)e).c_str(),
                    Tr(S_ERR_TITLE), MB_ICONERROR);
        return;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    DestroyWindow(g_wnd);   // WM_DESTROY закрывает приложение
}

// Отмечаем то, что уже включено: скрытие с экрана входа, автологон и три состояния
// учётки отдельными строками (они только показывают — меняются в свойствах).
static void MenuStateChecks(HMENU m, const Row& r, bool single) {
    if (!single) return;
    bool hid = false;
    for (size_t k = 0; k < g_hidden.size(); ++k)
        if (!_wcsicmp(g_hidden[k].c_str(), r.u.name.c_str())) { hid = true; break; }
    CheckMenuItem(m, IDM_HIDE, MF_BYCOMMAND | (hid ? MF_CHECKED : MF_UNCHECKED));
    const bool al = !g_autoUser.empty() && !_wcsicmp(g_autoUser.c_str(), r.u.name.c_str());
    CheckMenuItem(m, IDM_AL, MF_BYCOMMAND | (al ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuItem(m, IDM_CMDAS, MF_BYCOMMAND | (RunAsHasSaved(r.u.name) ? MF_CHECKED : MF_UNCHECKED));
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(m, MF_STRING | MF_GRAYED, IDM_ST_DISABLED, Tr(S_CTX_ST_DISABLED));
    AppendMenuW(m, MF_STRING | MF_GRAYED, IDM_ST_NEVER, Tr(S_CTX_ST_NEVER));
    AppendMenuW(m, MF_STRING | MF_GRAYED, IDM_ST_LOCKED, Tr(S_CTX_ST_LOCKED));
    CheckMenuItem(m, IDM_ST_DISABLED,
                  MF_BYCOMMAND | ((r.u.flags & UF_ACCOUNTDISABLE) ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuItem(m, IDM_ST_NEVER,
                  MF_BYCOMMAND | ((r.u.flags & UF_DONT_EXPIRE_PASSWD) ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuItem(m, IDM_ST_LOCKED,
                  MF_BYCOMMAND | ((r.u.flags & UF_LOCKOUT) ? MF_CHECKED : MF_UNCHECKED));
}

static void ShowContextMenu(POINT ptScreen) {
    int ri = 0;
    bool have = SelectedRow(ri);
    HMENU m = CreatePopupMenu();
    if (have) {
        AppendMenuW(m, MF_STRING, IDM_DETAILS, Tr(S_CTX_DETAILS));
        AppendMenuW(m, MF_STRING, IDM_PROPS, Tr(S_CTX_PROPS));
        AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
        std::vector<int> sel = SelectedRows();
        int n = (int)sel.size();
        const bool single = n == 1;
        const Row& r = g_rows[sel.empty() ? 0 : sel[0]];
        AppendMenuW(m, MF_STRING, IDM_HIDE,
                    Fmt(single ? S_CTX_HIDE : S_CTX_HIDE_N, n).c_str());
        AppendMenuW(m, MF_STRING, IDM_UNHIDE,
                    Fmt(single ? S_CTX_UNHIDE : S_CTX_UNHIDE_N, n).c_str());
        AppendMenuW(m, MF_STRING, IDM_AL, Tr(S_CTX_AL));
        AppendMenuW(m, single ? MF_STRING : MF_STRING | MF_GRAYED, IDM_CMDAS, Tr(S_CTX_CMDAS));
        AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
        MenuStateChecks(m, r, single);   // галочки состояния — по одной выбранной учётке
        UINT delFlags = single ? MF_STRING : MF_STRING | MF_GRAYED;
        AppendMenuW(m, delFlags, IDM_DELETE, Tr(S_CTX_DELETE));
    } else {
        AppendMenuW(m, MF_STRING, IDM_REFRESH, Tr(S_CTX_REFRESH));
        AppendMenuW(m, MF_STRING, IDM_NEW, Tr(S_CTX_NEW));
    }
    UINT cmd = TrackPopupMenuEx(m, TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
                                ptScreen.x, ptScreen.y, g_wnd, nullptr);
    DestroyMenu(m);
    if (cmd) SendMessageW(g_wnd, WM_COMMAND, MAKEWPARAM(cmd, 0), 0);
}

// свойства выбранной строки (список может быть отсортирован — идём через lParam)
static void ShowProps() {
    int i = ListView_GetNextItem(g_list, -1, LVNI_SELECTED);
    if (i < 0) return;
    LVITEMW it = {};
    it.mask = LVIF_PARAM;
    it.iItem = i;
    if (!SendMessageW(g_list, LVM_GETITEMW, 0, (LPARAM)&it)) return;
    const Row& r = g_rows[it.lParam];
    std::vector<std::wstring> others;
    for (size_t k = 0; k < g_rows.size(); ++k)
        if (g_rows[k].u.name != r.u.name) others.push_back(g_rows[k].u.name);
    if (OpenUserProps(g_wnd, r.u, others)) Refresh();
}

static void ShowDetails(int lvIndex) {
    LVITEMW it = {};
    it.mask = LVIF_PARAM;
    it.iItem = lvIndex;
    if (!SendMessageW(g_list, LVM_GETITEMW, 0, (LPARAM)&it)) return;
    const Row& r = g_rows[it.lParam];
    OpenUserDetail(g_wnd, r.u, r.sessionLine);
}

static LRESULT CALLBACK WndProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        g_wnd = h;
        NONCLIENTMETRICSW ncm = {};
        ncm.cbSize = sizeof(ncm);
        if (SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0))
            g_font = CreateFontIndirectW(&ncm.lfMessageFont);
        if (!g_font) g_font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
        g_status = CreateWindowExW(0, STATUSCLASSNAMEW, L"", WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, h, nullptr, nullptr, nullptr);
        g_list = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                                 WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SHOWSELALWAYS,   // множественное выделение — для пакетов
                                 0, 0, 0, 0, h, nullptr, nullptr, nullptr);
        ListView_SetExtendedListViewStyle(g_list,
            LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER | LVS_EX_HEADERDRAGDROP);
        for (int c = 0; c < C_COUNT; ++c) {
            LVCOLUMNW col = {};
            col.mask = LVCF_TEXT | LVCF_WIDTH;
            col.pszText = const_cast<wchar_t*>(Tr(kColIds[c]));
            col.cx = kColWidths[c];
            SendMessageW(g_list, LVM_INSERTCOLUMNW, c, (LPARAM)&col);
        }
        SendMessageW(g_list, WM_SETFONT, (WPARAM)g_font, TRUE);
        SendMessageW(g_status, WM_SETFONT, (WPARAM)g_font, TRUE);
        HINSTANCE hi = GetModuleHandleW(nullptr);
        g_tip = CreateWindowExW(0, TOOLTIPS_CLASS, nullptr, WS_POPUP | TTS_NOPREFIX | TTS_ALWAYSTIP,
                                CW_USEDEFAULT, CW_USEDEFAULT, 0, 0, h, nullptr, hi, nullptr);
        SendMessageW(g_tip, TTM_SETMAXTIPWIDTH, 0, 360);
        SendMessageW(g_tip, TTM_SETDELAYTIME, TTDT_AUTOPOP, 8000);
        g_btnRefresh = MkBtn(h, Tr(S_BTN_REFRESH), BTN_REFRESH, hi);
        g_btnNew = MkBtn(h, Tr(S_BTN_NEW), BTN_NEW, hi);
        SendMessageW(g_btnRefresh, WM_SETFONT, (WPARAM)g_font, TRUE);
        SendMessageW(g_btnNew, WM_SETFONT, (WPARAM)g_font, TRUE);
        AddTip(g_btnRefresh, Tr(S_TIP_REFRESH));
        AddTip(g_btnNew, Tr(S_TIP_NEW));
        for (int i = 0; i < kSnapCount; ++i) {
            g_snaps[i].btn = MkBtn(h, SnapLabel(g_snaps[i]), BTN_SNAP + i, hi);
            SendMessageW(g_snaps[i].btn, WM_SETFONT, (WPARAM)g_font, TRUE);
            AddTip(g_snaps[i].btn, Tr(g_snaps[i].tip));
        }
        g_cbEn = CreateWindowExW(0, L"BUTTON", L"Force EN",
                                 WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                                 0, 0, 10, 10, h, (HMENU)(INT_PTR)BTN_FORCE_EN, hi, nullptr);
        SendMessageW(g_cbEn, WM_SETFONT, (WPARAM)g_font, TRUE);
        SendMessageW(g_cbEn, BM_SETCHECK, g_forceEn ? BST_CHECKED : BST_UNCHECKED, 0);
        AddTip(g_cbEn, Tr(S_TIP_FORCE_EN));
        LoadColumnState();
        Refresh();
        return 0;
    }
    case WM_SIZE: {
        SendMessageW(g_status, WM_SIZE, 0, 0);
        RECT rc, rs;
        GetClientRect(h, &rc);
        GetWindowRect(g_status, &rs);
        int statusH = rs.bottom - rs.top;
        TEXTMETRICW tm = {};
        HDC dc = GetDC(h);
        HFONT old = g_font ? (HFONT)SelectObject(dc, g_font) : nullptr;
        GetTextMetricsW(dc, &tm);
        if (old) SelectObject(dc, old);
        ReleaseDC(h, dc);
        int bh = tm.tmHeight + 14, pad = 6;
        int by = rc.bottom - statusH - bh - pad;   // нижняя строка ряда; строки растут вверх
        int x = pad;
        struct Place {
            HWND hw; int w;
        };
        std::vector<Place> items;
        items.push_back({ g_btnRefresh, TextPx(Tr(S_BTN_REFRESH)) + 24 });
        items.push_back({ g_btnNew, TextPx(Tr(S_BTN_NEW)) + 24 });
        x += pad;   // небольшой зазор перед оснастками
        for (int i = 0; i < kSnapCount; ++i) items.push_back({ g_snaps[i].btn, TextPx(SnapLabel(g_snaps[i])) + 24 });
        items.push_back({ g_cbEn, TextPx(L"Force EN") + 30 });
        for (size_t i = 0; i < items.size(); ++i) {
            if (x > pad && x + items[i].w > rc.right - pad) { by -= bh + 2; x = pad; }
            MoveWindow(items[i].hw, x, by, items[i].w, bh, TRUE);
            x += items[i].w + pad;
        }
        MoveWindow(g_list, 0, 0, rc.right, by - pad, TRUE);
        if (wp != SIZE_MINIMIZED) ScheduleSave();
        return 0;
    }
    case WM_GETMINMAXINFO: {
        // нижний ряд кнопок не должен обрезаться: минимальная ширина — по его размеру
        MINMAXINFO* mmi = reinterpret_cast<MINMAXINFO*>(lp);
        int need = BarWidth();
        if (need < 760) need = 760;
        mmi->ptMinTrackSize.x = need;
        mmi->ptMinTrackSize.y = 360;
        return 0;
    }
    case WM_MOVE:
    case WM_EXITSIZEMOVE:
        ScheduleSave();
        return 0;
    case WM_TIMER:
        if (wp == TIMER_SAVE) { KillTimer(h, TIMER_SAVE); SaveMain(); }
        if (wp == TIMER_UILANG) { KillTimer(h, TIMER_UILANG); g_snapHold = false; MaybeRestoreLang(); }
        if (wp == TIMER_CMDWATCH) CmdWatchTick();
        return 0;
    case WM_INITMENU: {
        // те же отметки, что в контекстном меню: что уже включено у выбранной учётки
        int ri = 0;
        HMENU mnu = GetMenu(h);
        bool hid = false, al = false, pw = false;
        UINT flags = 0;
        if (SelectedRow(ri) && SelectedRows().size() == 1) {
            const Row& r = g_rows[ri];
            for (size_t k = 0; k < g_hidden.size(); ++k)
                if (!_wcsicmp(g_hidden[k].c_str(), r.u.name.c_str())) { hid = true; break; }
            al = !g_autoUser.empty() && !_wcsicmp(g_autoUser.c_str(), r.u.name.c_str());
            flags = r.u.flags;
            pw = RunAsHasSaved(r.u.name);
        }
        CheckMenuItem(mnu, IDM_HIDE, MF_BYCOMMAND | (hid ? MF_CHECKED : MF_UNCHECKED));
        CheckMenuItem(mnu, IDM_AL, MF_BYCOMMAND | (al ? MF_CHECKED : MF_UNCHECKED));
        CheckMenuItem(mnu, IDM_CMDAS, MF_BYCOMMAND | (pw ? MF_CHECKED : MF_UNCHECKED));
        CheckMenuItem(mnu, IDM_ST_DISABLED,
                      MF_BYCOMMAND | ((flags & UF_ACCOUNTDISABLE) ? MF_CHECKED : MF_UNCHECKED));
        CheckMenuItem(mnu, IDM_ST_NEVER,
                      MF_BYCOMMAND | ((flags & UF_DONT_EXPIRE_PASSWD) ? MF_CHECKED : MF_UNCHECKED));
        CheckMenuItem(mnu, IDM_ST_LOCKED,
                      MF_BYCOMMAND | ((flags & UF_LOCKOUT) ? MF_CHECKED : MF_UNCHECKED));
        return 0;
    }
    case WM_SETFOCUS:
        SetFocus(g_list);
        return 0;
    case WM_NOTIFY: {
        NMHDR* n = reinterpret_cast<NMHDR*>(lp);
        if (n->hwndFrom == g_list) {
            if (n->code == LVN_COLUMNCLICK) {
                int c = reinterpret_cast<NMLISTVIEW*>(lp)->iSubItem;
                if (c == g_sortCol) g_sortAsc = !g_sortAsc; else { g_sortCol = c; g_sortAsc = true; }
                ListView_SortItems(g_list, CmpRows, 0);
                ScheduleSave();
            } else if (n->code == NM_DBLCLK) {
                int i = reinterpret_cast<NMITEMACTIVATE*>(lp)->iItem;
                if (i >= 0) ShowDetails(i);
            } else if (n->code == NM_RCLICK) {
                POINT pt;
                GetCursorPos(&pt);
                LVHITTESTINFO ht = {};
                ht.pt = pt;
                ScreenToClient(g_list, &ht.pt);
                int i = ListView_SubItemHitTest(g_list, &ht);
                if (i >= 0 && !(ListView_GetItemState(g_list, i, LVIS_SELECTED) & LVIS_SELECTED)) {
                    ListView_SetItemState(g_list, -1, 0, LVIS_SELECTED);
                    ListView_SetItemState(g_list, i, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
                }
                ShowContextMenu(pt);
            } else if (n->code == LVN_KEYDOWN) {
                WORD k = reinterpret_cast<NMLVKEYDOWN*>(lp)->wVKey;
                if (k == VK_RETURN) {
                    int i = ListView_GetNextItem(g_list, -1, LVNI_SELECTED);
                    if (i >= 0) ShowDetails(i);
                } else if (k == VK_F4) {
                    ShowProps();
                }
            }
        } else if (n->hwndFrom == ListView_GetHeader(g_list) &&
                   (n->code == HDN_ENDTRACKW || n->code == HDN_ITEMCHANGEDW ||
                    n->code == HDN_ENDDRAG || n->code == HDN_DIVIDERDBLCLICKW)) {
            ScheduleSave();
        }
        return 0;
    }
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDM_REFRESH: Refresh(); break;
        case IDM_EXIT: DestroyWindow(h); break;
        case IDM_DETAILS: {
            int i = ListView_GetNextItem(g_list, -1, LVNI_SELECTED);
            if (i >= 0) ShowDetails(i);
            break;
        }
        case IDM_PROPS: ShowProps(); break;
        case IDM_NEW: CreateNewUser(); break;
        case IDM_DELETE: DeleteSelected(); break;
        case IDM_HIDE: SetHiddenForSelection(true); break;
        case IDM_UNHIDE: SetHiddenForSelection(false); break;
        case IDM_AL: AutoLogonForSelection(); break;
        case IDM_CMDAS: CmdAsForSelection(); break;
        case IDM_CODES: MessageBoxW(h, FailureGlossary().c_str(), Tr(S_FAIL_TITLE), MB_OK | MB_ICONINFORMATION); break;
        case IDM_LANG_AUTO: ChangeLang(0); break;
        case IDM_LANG_RU: ChangeLang(1); break;
        case IDM_LANG_EN: ChangeLang(2); break;
        case BTN_REFRESH: Refresh(); break;
        case BTN_NEW: CreateNewUser(); break;
        case BTN_FORCE_EN: {
            const bool on = SendMessageW(g_cbEn, BM_GETCHECK, 0, 0) == BST_CHECKED;
            if (on != g_forceEn) {
                g_forceEn = on;
                SetEnglishNames(on);
                SaveUi();
                Refresh();          // колонка «Группы» перерисовывается сразу
                if (on) {           // сразу сказать, если английских ресурсов в системе нет
                    const std::wstring dir = SysDirSame();
                    const LangProbe pr = ProbeEn(dir, L"mmc.exe");
                    if (!pr.installed) ForceEnTalk(pr, HostPath(dir, L"mmc.exe"), L"mmc.exe", nullptr, true);
                }
            }
            break;
        }
        case IDM_ABOUT: MessageBoxW(h, Tr(S_ABOUT_TEXT), Tr(S_MENU_ABOUT), MB_ICONINFORMATION); break;
        default: {
            int id = LOWORD(wp);
            if (id >= BTN_SNAP && id < BTN_SNAP + kSnapCount)
                RunSnap(g_snaps[id - BTN_SNAP]);
            break;
        }
        }
        return 0;
    case WM_APP_CREATED:
        if (g_cc && (int)wp == g_cc->serial) { ApplyCreated(); ReleaseCreated(g_cc); g_cc = nullptr; }
        return 0;
    case WM_ENDSESSION:   // выход из Windows: питание не пропало, вернуть язык можно сейчас
        if (wp) UiLangRestore();
        return 0;
    case WM_DESTROY:
        KillTimer(h, TIMER_UILANG);
        DropCmdWatch();
        UiLangRestore();
        KillTimer(h, TIMER_SAVE);
        SaveMain();
        if (g_cc) { InterlockedExchange(&g_cc->cancel, 1); ReleaseCreated(g_cc); g_cc = nullptr; }
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

int WINAPI WinMain(HINSTANCE hi, HINSTANCE, LPSTR, int show) {
    UiLangRecover();   // язык пользователя, не возвращённый после аварийного выхода
    const int langPref = IniGetInt(L"ui", L"lang", 0);
    g_langPref = langPref;
    SetLang(langPref == 0 ? AutoLang() : (langPref == 1 ? 1 : 2));
    g_forceEn = IniGetInt(L"ui", L"force_en", 0) != 0;
    SetEnglishNames(g_forceEn);
    INITCOMMONCONTROLSEX ic = {sizeof(ic), ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES};
    InitCommonControlsEx(&ic);
    EnableSecurityPrivilege();   // нужно для чтения журнала Security и политики аудита

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hi;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"WinUserAuditorWnd";
    wc.hIcon = AppIcon(FALSE);
    wc.hIconSm = AppIcon(TRUE);
    RegisterClassExW(&wc);

    HMENU mb = CreateMenu(), mf = CreatePopupMenu(), mu = CreatePopupMenu(), mh = CreatePopupMenu();
    HMENU ml = CreatePopupMenu();
    AppendMenuW(ml, MF_STRING, IDM_LANG_AUTO, Tr(S_LANG_AUTO));
    AppendMenuW(ml, MF_STRING, IDM_LANG_RU, Tr(S_LANG_RU));
    AppendMenuW(ml, MF_STRING, IDM_LANG_EN, Tr(S_LANG_EN));
    CheckMenuItem(ml, (UINT)(IDM_LANG_AUTO + langPref), MF_BYCOMMAND | MF_CHECKED);
    AppendMenuW(mf, MF_STRING, IDM_REFRESH, Tr(S_MENU_REFRESH));
    AppendMenuW(mf, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(mf, MF_STRING, IDM_EXIT, Tr(S_MENU_EXIT));
    AppendMenuW(mu, MF_STRING, IDM_NEW, (std::wstring(Tr(S_CTX_NEW)) + L"\tIns").c_str());
    AppendMenuW(mu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(mu, MF_STRING, IDM_DETAILS, Tr(S_MENU_DETAILS));
    AppendMenuW(mu, MF_STRING, IDM_PROPS, Tr(S_MENU_PROPS));
    AppendMenuW(mu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(mu, MF_STRING, IDM_HIDE, Tr(S_CTX_HIDE));
    AppendMenuW(mu, MF_STRING, IDM_UNHIDE, Tr(S_CTX_UNHIDE));
    AppendMenuW(mu, MF_STRING, IDM_AL, Tr(S_MENU_AL));
    AppendMenuW(mu, MF_STRING, IDM_CMDAS, Tr(S_CTX_CMDAS));
    AppendMenuW(mu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(mu, MF_STRING | MF_GRAYED, IDM_ST_DISABLED, Tr(S_CTX_ST_DISABLED));
    AppendMenuW(mu, MF_STRING | MF_GRAYED, IDM_ST_NEVER, Tr(S_CTX_ST_NEVER));
    AppendMenuW(mu, MF_STRING | MF_GRAYED, IDM_ST_LOCKED, Tr(S_CTX_ST_LOCKED));
    AppendMenuW(mu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(mu, MF_STRING, IDM_DELETE, Tr(S_MENU_DELETE));
    AppendMenuW(mh, MF_STRING, IDM_CODES, Tr(S_FAIL_TITLE));
    AppendMenuW(mh, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(mh, MF_STRING, IDM_ABOUT, Tr(S_MENU_ABOUT));
    AppendMenuW(mb, MF_POPUP, (UINT_PTR)mf, Tr(S_MENU_FILE));
    AppendMenuW(mb, MF_POPUP, (UINT_PTR)mu, Tr(S_MENU_USER));
    AppendMenuW(mb, MF_POPUP, (UINT_PTR)mh, Tr(S_MENU_HELP));
    AppendMenuW(mb, MF_POPUP, (UINT_PTR)ml, Fmt(S_LANG_SET, CurLang() == 1 ? Tr(S_LANG_RU) : Tr(S_LANG_EN)).c_str());

    int x = IniGetInt(kSec, L"x", 0x7FFFFFFF), y = IniGetInt(kSec, L"y", 0x7FFFFFFF);
    int w = IniGetInt(kSec, L"w", 0), hgt = IniGetInt(kSec, L"h", 0);
    if (w < 400 || hgt < 250) { w = 1180; hgt = 460; x = y = CW_USEDEFAULT; }
    else {
        RECT r = {x, y, x + w, y + hgt};
        if (x == 0x7FFFFFFF || !RectVisible(r)) x = y = CW_USEDEFAULT;
    }
    HWND win = CreateWindowExW(0, wc.lpszClassName, kWindowTitle, WS_OVERLAPPEDWINDOW,
                               x, y, w, hgt, nullptr, mb, hi, nullptr);
    ShowWindow(win, IniGetInt(kSec, L"max", 0) ? SW_SHOWMAXIMIZED : show);
    UpdateWindow(win);

    ACCEL acc[] = {{FVIRTKEY, VK_F5, IDM_REFRESH}, {FVIRTKEY, VK_F4, IDM_PROPS},
                   {FVIRTKEY, VK_INSERT, IDM_NEW}, {FVIRTKEY, VK_DELETE, IDM_DELETE}};
    HACCEL ha = CreateAcceleratorTableW(acc, 4);
    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0) > 0) {
        if (TranslateAcceleratorW(win, ha, &m)) continue;
        // Навигация Tab/Esc — только для окон пользователей (в главном окне Enter нужен списку)
        HWND root = GetAncestor(m.hwnd, GA_ROOT);
        if (root && root != win && IsDialogMessageW(root, &m)) continue;
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    return (int)m.wParam;
}
