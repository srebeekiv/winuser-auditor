// WinUser Auditor — портабл GUI для просмотра и аудита локальных учётных записей Windows.
// Чистый Win32 API: без .NET, без VC++ Redist. Цель: Windows Vista … Windows 11 / Server.
#include <windows.h>
#include <commctrl.h>
#include <lm.h>
#include <wtsapi32.h>
#include <algorithm>
#include <string>
#include <vector>
#include <cstdio>
#include "users.h"

enum Col {
    C_NAME, C_FULL, C_ACCT, C_SESSION, C_LOGON, C_IDLE, C_LASTLOGON, C_GROUPS, C_COMMENT, C_COUNT
};
static const wchar_t* kColNames[C_COUNT] = {
    L"Пользователь", L"Полное имя", L"Учётная запись", L"Сессия", L"Вход (текущий)",
    L"Простой", L"Последний вход", L"Группы", L"Описание"
};
static const int kColWidths[C_COUNT] = {130, 140, 110, 90, 130, 80, 130, 220, 200};

struct Row {
    UserInfo u;
    std::wstring cell[C_COUNT];
    ULONGLONG logonKey = 0, idleKey = 0, lastKey = 0;
};

static HWND g_wnd, g_list, g_status;
static std::vector<Row> g_rows;
static int g_sortCol = C_NAME;
static bool g_sortAsc = true;

#define IDM_REFRESH 101
#define IDM_EXIT    102
#define IDM_ABOUT   103

static std::wstring Join(const std::vector<std::wstring>& v, const wchar_t* sep) {
    std::wstring r;
    for (size_t i = 0; i < v.size(); ++i) { if (i) r += sep; r += v[i]; }
    return r;
}

static std::wstring AccountState(DWORD f) {
    std::wstring s;
    if (f & UF_ACCOUNTDISABLE) s = L"Отключена";
    else s = L"Включена";
    if (f & UF_LOCKOUT) s += L", заблокирована";
    return s;
}

static void BuildRows() {
    std::vector<UserInfo> users;
    std::vector<SessionInfo> sess;
    std::wstring err;
    g_rows.clear();
    if (!LoadUsers(users, err)) {
        MessageBoxW(g_wnd, err.c_str(), L"Ошибка", MB_ICONERROR);
        return;
    }
    LoadSessions(sess);
    for (auto& u : users) {
        Row r;
        r.u = u;
        // ищем сессию пользователя (предпочитаем активную)
        const SessionInfo* best = nullptr;
        for (auto& s : sess) {
            if (_wcsicmp(s.user.c_str(), u.name.c_str()) != 0) continue;
            if (!best || (s.state == WTSActive && best->state != WTSActive)) best = &s;
        }
        r.cell[C_NAME] = u.name;
        r.cell[C_FULL] = u.fullName;
        r.cell[C_ACCT] = AccountState(u.flags);
        if (best) {
            r.cell[C_SESSION] = SessionStateName(best->state);
            r.cell[C_LOGON] = FormatFileTime(best->logonFt);
            r.logonKey = best->logonFt;
            if (best->lastInputFt && best->nowFt > best->lastInputFt) {
                ULONGLONG idle = (best->nowFt - best->lastInputFt) / 10000000ULL;
                r.idleKey = idle;
                r.cell[C_IDLE] = FormatDuration(idle);
            }
        }
        r.lastKey = u.lastLogonFt;
        r.cell[C_LASTLOGON] = u.lastLogonFt ? FormatFileTime(u.lastLogonFt) : L"никогда";
        std::vector<std::wstring> g = u.groups;
        std::sort(g.begin(), g.end());
        r.cell[C_GROUPS] = Join(g, L", ");
        r.cell[C_COMMENT] = u.comment;
        g_rows.push_back(r);
    }
}

static int CALLBACK CmpRows(LPARAM a, LPARAM b, LPARAM) {
    const Row& x = g_rows[a];
    const Row& y = g_rows[b];
    int r = 0;
    switch (g_sortCol) {
    case C_LOGON:     r = (x.logonKey < y.logonKey) ? -1 : (x.logonKey > y.logonKey); break;
    case C_IDLE:      r = (x.idleKey < y.idleKey) ? -1 : (x.idleKey > y.idleKey); break;
    case C_LASTLOGON: r = (x.lastKey < y.lastKey) ? -1 : (x.lastKey > y.lastKey); break;
    default:          r = _wcsicmp(x.cell[g_sortCol].c_str(), y.cell[g_sortCol].c_str());
    }
    return g_sortAsc ? r : -r;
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
    BuildRows();
    Populate();
    int online = 0;
    for (auto& r : g_rows) if (!r.cell[C_SESSION].empty()) ++online;
    wchar_t b[160];
    SYSTEMTIME t;
    GetLocalTime(&t);
    swprintf(b, 160, L" Пользователей: %u   В сессиях: %d   Обновлено: %02u:%02u:%02u",
             (unsigned)g_rows.size(), online, t.wHour, t.wMinute, t.wSecond);
    SetWindowTextW(g_status, b);
    SetCursor(LoadCursor(nullptr, IDC_ARROW));
}

static void ShowDetails(int lvIndex) {
    LVITEMW it = {};
    it.mask = LVIF_PARAM;
    it.iItem = lvIndex;
    if (!SendMessageW(g_list, LVM_GETITEMW, 0, (LPARAM)&it)) return;
    const Row& r = g_rows[it.lParam];
    std::wstring m = L"Пользователь: " + r.u.name + L"\n";
    m += L"RID: " + std::to_wstring(r.u.rid) + L"\n";
    m += L"Группы: " + (r.cell[C_GROUPS].empty() ? std::wstring(L"—") : r.cell[C_GROUPS]) + L"\n";
    m += L"Входов (по данным SAM): " + std::to_wstring(r.u.numLogons) + L"\n";
    m += L"Неверных паролей: " + std::to_wstring(r.u.badPwCount) + L"\n\n";
    m += L"(Окно с историей входов и редактированием — в следующем этапе.)";
    MessageBoxW(g_wnd, m.c_str(), L"Сведения", MB_ICONINFORMATION);
}

static LRESULT CALLBACK WndProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        g_wnd = h;
        g_status = CreateWindowExW(0, STATUSCLASSNAMEW, L"", WS_CHILD | WS_VISIBLE, 0, 0, 0, 0,
                                   h, nullptr, nullptr, nullptr);
        g_list = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                                 WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SHOWSELALWAYS | LVS_SINGLESEL,
                                 0, 0, 0, 0, h, nullptr, nullptr, nullptr);
        ListView_SetExtendedListViewStyle(g_list,
            LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER | LVS_EX_HEADERDRAGDROP);
        for (int c = 0; c < C_COUNT; ++c) {
            LVCOLUMNW col = {};
            col.mask = LVCF_TEXT | LVCF_WIDTH;
            col.pszText = const_cast<wchar_t*>(kColNames[c]);
            col.cx = kColWidths[c];
            SendMessageW(g_list, LVM_INSERTCOLUMNW, c, (LPARAM)&col);
        }
        NONCLIENTMETRICSW ncm = {};
        ncm.cbSize = sizeof(ncm);
        if (SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0)) {
            HFONT f = CreateFontIndirectW(&ncm.lfMessageFont);
            SendMessageW(g_list, WM_SETFONT, (WPARAM)f, TRUE);
            SendMessageW(g_status, WM_SETFONT, (WPARAM)f, TRUE);
        }
        Refresh();
        return 0;
    }
    case WM_SIZE: {
        SendMessageW(g_status, WM_SIZE, 0, 0);
        RECT rc, rs;
        GetClientRect(h, &rc);
        GetWindowRect(g_status, &rs);
        int sh = rs.bottom - rs.top;
        MoveWindow(g_list, 0, 0, rc.right, rc.bottom - sh, TRUE);
        return 0;
    }
    case WM_NOTIFY: {
        NMHDR* n = reinterpret_cast<NMHDR*>(lp);
        if (n->hwndFrom == g_list) {
            if (n->code == LVN_COLUMNCLICK) {
                int c = reinterpret_cast<NMLISTVIEW*>(lp)->iSubItem;
                if (c == g_sortCol) g_sortAsc = !g_sortAsc; else { g_sortCol = c; g_sortAsc = true; }
                ListView_SortItems(g_list, CmpRows, 0);
            } else if (n->code == NM_DBLCLK) {
                int i = reinterpret_cast<NMITEMACTIVATE*>(lp)->iItem;
                if (i >= 0) ShowDetails(i);
            }
        }
        return 0;
    }
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDM_REFRESH: Refresh(); break;
        case IDM_EXIT: DestroyWindow(h); break;
        case IDM_ABOUT:
            MessageBoxW(h, L"WinUser Auditor\nПортабл-аудитор локальных учётных записей Windows.\n"
                           L"https://github.com/srebeekiv/winuser-auditor",
                        L"О программе", MB_ICONINFORMATION);
            break;
        }
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

int WINAPI WinMain(HINSTANCE hi, HINSTANCE, LPSTR, int show) {
    INITCOMMONCONTROLSEX ic = {sizeof(ic), ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES};
    InitCommonControlsEx(&ic);

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hi;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"WinUserAuditorWnd";
    wc.hIcon = LoadIcon(nullptr, IDI_APPLICATION);
    RegisterClassExW(&wc);

    HMENU mb = CreateMenu(), mf = CreatePopupMenu(), mh = CreatePopupMenu();
    AppendMenuW(mf, MF_STRING, IDM_REFRESH, L"Обновить\tF5");
    AppendMenuW(mf, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(mf, MF_STRING, IDM_EXIT, L"Выход");
    AppendMenuW(mh, MF_STRING, IDM_ABOUT, L"О программе");
    AppendMenuW(mb, MF_POPUP, (UINT_PTR)mf, L"Файл");
    AppendMenuW(mb, MF_POPUP, (UINT_PTR)mh, L"Справка");

    HWND w = CreateWindowExW(0, wc.lpszClassName, L"Аудитор учётных записей Windows",
                             WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 1180, 460,
                             nullptr, mb, hi, nullptr);
    ShowWindow(w, show);
    UpdateWindow(w);

    ACCEL acc[] = {{FVIRTKEY, VK_F5, IDM_REFRESH}};
    HACCEL ha = CreateAcceleratorTableW(acc, 1);
    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0) > 0) {
        if (!TranslateAcceleratorW(w, ha, &m)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    return (int)m.wParam;
}
