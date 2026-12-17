#include "newuser.h"
#include "wellknown.h"
#include <commctrl.h>
#include <lm.h>
#include <algorithm>
#include <string>
#include <vector>
#include "common.h"
#include "apply.h"
#include "patch.h"

#define WM_NU_QUIT (WM_APP + 32)

enum { NU_NAME = 501, NU_FULL, NU_COMMENT, NU_NEVER, NU_HIDDEN, NU_PWD, NU_PWD2, NU_LIST = 520, NU_OK = 1, NU_CANCEL = 3 };
static const wchar_t* kNuClass = L"WuaNewUserWnd";

struct NuState {
    HWND hwnd = nullptr, lblName = nullptr, edName = nullptr, hint = nullptr;
    HWND lblFull = nullptr, edFull = nullptr, lblComment = nullptr, edComment = nullptr;
    HWND cbNever = nullptr, cbHidden = nullptr, lblPwd = nullptr, edPwd = nullptr, lblPwd2 = nullptr, edPwd2 = nullptr;
    HWND lblGroups = nullptr, list = nullptr, status = nullptr, btnOk = nullptr, btnCancel = nullptr;
    std::vector<std::wstring> groups, taken;
    std::wstring created;
    bool done = false;
};

static std::wstring NuGet(HWND h) {
    int n = GetWindowTextLengthW(h);
    if (n <= 0) return L"";
    std::wstring s;
    s.resize((size_t)n + 1);
    int got = GetWindowTextW(h, &s[0], n + 1);
    s.resize(got < 0 ? 0 : (size_t)got);
    return s;
}
static bool NuChecked(HWND h) { return SendMessageW(h, BM_GETCHECK, 0, 0) == BST_CHECKED; }
static int NuTextW(HWND h, const wchar_t* s) {
    HDC dc = GetDC(h);
    HFONT old = g_font ? (HFONT)SelectObject(dc, g_font) : nullptr;
    SIZE sz = {};
    GetTextExtentPoint32W(dc, s, lstrlenW(s), &sz);
    if (old) SelectObject(dc, old);
    ReleaseDC(h, dc);
    return sz.cx;
}
static HWND NuMk(HWND h, const wchar_t* cls, const wchar_t* text, DWORD style, int id, HINSTANCE hi) {
    return CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 10, 10, h,
                           (HMENU)(INT_PTR)id, hi, nullptr);
}

static std::wstring NuGroupsOf(NuState* s) {
    std::vector<std::wstring> sel;
    int n = ListView_GetItemCount(s->list);
    for (int i = 0; i < n; ++i) if (ListView_GetCheckState(s->list, i)) sel.push_back(s->groups[i]);
    if (sel.empty()) return Tr(S_NEW_GROUPS_NONE);
    std::wstring r;
    // в подтверждении — пара «Administrators (Администраторы)»: видно и как в окне, и что уйдёт в Windows
    for (size_t i = 0; i < sel.size(); ++i) { if (i) r += L", "; r += DisplayNamePair(sel[i]); }
    return r;
}

static void NuLayout(NuState* s) {
    RECT rc;
    GetClientRect(s->hwnd, &rc);
    HDC dc = GetDC(s->hwnd);
    HFONT old = g_font ? (HFONT)SelectObject(dc, g_font) : nullptr;
    SIZE sz = {};
    GetTextExtentPoint32W(dc, L"АаБб", 4, &sz);
    if (old) SelectObject(dc, old);
    ReleaseDC(s->hwnd, dc);
    const int pad = 10, lh = sz.cy + 2, edh = lh + 10, gap = 6, cbh = lh + 6;
    int w = rc.right - 2 * pad, half = w / 2 - gap / 2, y = pad;
    int by = rc.bottom - pad - edh;
    int bw = NuTextW(s->hwnd, Tr(S_NEW_TITLE)) + 30, cw = NuTextW(s->hwnd, Tr(S_PRP_CANCEL)) + 30;
    MoveWindow(s->btnOk, rc.right - pad - bw, by, bw, edh, TRUE);
    MoveWindow(s->btnCancel, rc.right - pad - bw - gap - cw, by, cw, edh, TRUE);
    int statusTop = by - gap - lh * 2;
    MoveWindow(s->status, pad, statusTop, w, lh * 2, TRUE);
    int listBottom = statusTop - gap;
    MoveWindow(s->lblName, pad, y, w, lh, TRUE);                      y += lh + 2;
    MoveWindow(s->edName, pad, y, half, edh, TRUE);                   y += edh + 2;
    MoveWindow(s->hint, pad, y, w, lh, TRUE);                         y += lh + gap;
    MoveWindow(s->lblFull, pad, y, w, lh, TRUE);                      y += lh + 2;
    MoveWindow(s->edFull, pad, y, w, edh, TRUE);                      y += edh + gap;
    MoveWindow(s->lblComment, pad, y, w, lh, TRUE);                   y += lh + 2;
    MoveWindow(s->edComment, pad, y, w, edh, TRUE);                   y += edh + gap;
    MoveWindow(s->cbNever, pad, y, w, cbh, TRUE);                     y += cbh + 2;
    MoveWindow(s->cbHidden, pad, y, w, cbh, TRUE);                   y += cbh + 2;
    MoveWindow(s->lblPwd, pad, y, half, lh, TRUE);
    MoveWindow(s->lblPwd2, pad + half + gap, y, half, lh, TRUE);       y += lh + 2;
    MoveWindow(s->edPwd, pad, y, half, edh, TRUE);
    MoveWindow(s->edPwd2, pad + half + gap, y, half, edh, TRUE);       y += edh + 2;
    y += lh * 2 + 6;   // отступ на две строки подсказки о политике паролей
    MoveWindow(s->lblGroups, pad, y, w, lh, TRUE);                     y += lh + 2;
    MoveWindow(s->list, pad, y, w, listBottom - pad - y, TRUE);
}

static void NuCreate(NuState* s) {
    NewAccount na;
    na.name = NuGet(s->edName);
    na.fullName = NuGet(s->edFull);
    na.comment = NuGet(s->edComment);
    na.password = NuGet(s->edPwd);
    na.neverExpires = NuChecked(s->cbNever);
    na.hidden = NuChecked(s->cbHidden);
    wchar_t bad = 0;
    NameErr e = CheckAccountName(na.name, &bad);
    if (e == NAME_BAD_CHAR) { SetWindowTextW(s->status, Fmt(S_EN_NAME_CHAR, bad).c_str()); return; }
    if (e != NAME_OK) {
        const wchar_t* msg = e == NAME_EMPTY ? Tr(S_EN_NAME_EMPTY) : e == NAME_TOO_LONG ? Tr(S_EN_NAME_LONG)
                             : e == NAME_TRAILING_DOT ? Tr(S_EN_NAME_DOT) : Tr(S_EN_NAME_SPACE);
        SetWindowTextW(s->status, msg);
        return;
    }
    std::vector<std::wstring> taken = s->taken;
    for (size_t i = 0; i < s->groups.size(); ++i) taken.push_back(s->groups[i]);
    if (NameTaken(na.name, taken)) { SetWindowTextW(s->status, Tr(S_EN_NAME_TAKEN)); return; }
    if (na.password.empty() || na.password != NuGet(s->edPwd2)) {
        SetWindowTextW(s->status, na.password.empty() ? Tr(S_EN_PWD_EMPTY) : Tr(S_EN_PWD_MISMATCH));
        return;
    }
    int n = ListView_GetItemCount(s->list);
    for (int i = 0; i < n; ++i) if (ListView_GetCheckState(s->list, i)) na.groups.push_back(s->groups[i]);
    std::wstring q = Fmt(S_NEW_SUMMARY, na.name.c_str(), NuGroupsOf(s).c_str());
    if (MessageBoxW(s->hwnd, q.c_str(), Tr(S_NEW_TITLE), MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) != IDYES)
        return;
    DWORD err = 0;
    std::vector<OpError> post;
    if (!CreateAccount(na, err, post)) {
        SetWindowTextW(s->status, Fmt(S_NEW_FAIL, NetErrText(err).c_str(), (unsigned long)err).c_str());
        return;
    }
    s->created = na.name;
    if (!post.empty()) {
        std::wstring t = Fmt(S_NEW_CREATED, na.name.c_str()) + L"\r\n";
        for (size_t i = 0; i < post.size(); ++i) {
            StrId id = post[i].op == OP_FULLNAME ? S_OP_FULLNAME : S_OP_GROUP_ADD;
            t += std::wstring(L"• ") + Fmt(S_ST_OP_FAIL, Tr(id), NetErrText(post[i].code).c_str(),
                                   (unsigned long)post[i].code) + L"\r\n";
        }
        MessageBoxW(s->hwnd, t.c_str(), Tr(S_NEW_TITLE), MB_OK | MB_ICONWARNING);
    }
    s->done = true;
    PostMessageW(s->hwnd, WM_NU_QUIT, 0, 0);
}

static LRESULT CALLBACK NuProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    NuState* s = reinterpret_cast<NuState*>(GetWindowLongPtrW(h, GWLP_USERDATA));
    switch (msg) {
    case WM_CREATE: {
        s = reinterpret_cast<NuState*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(s));
        s->hwnd = h;
        HINSTANCE hi = GetModuleHandleW(nullptr);
        s->lblName = NuMk(h, L"STATIC", Tr(S_PRP_NAME), SS_LEFT, 0, hi);
        s->edName = NuMk(h, L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, NU_NAME, hi);
        s->hint = NuMk(h, L"STATIC", Tr(S_PRP_NAME_HINT), SS_LEFT, 0, hi);
        s->lblFull = NuMk(h, L"STATIC", Tr(S_PRP_FULL), SS_LEFT, 0, hi);
        s->edFull = NuMk(h, L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, NU_FULL, hi);
        s->lblComment = NuMk(h, L"STATIC", Tr(S_PRP_COMMENT), SS_LEFT, 0, hi);
        s->edComment = NuMk(h, L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, NU_COMMENT, hi);
        s->cbNever = NuMk(h, L"BUTTON", Tr(S_PRP_NEVER), BS_AUTOCHECKBOX | WS_TABSTOP, NU_NEVER, hi);
        s->cbHidden = NuMk(h, L"BUTTON", Tr(S_PRP_HIDDEN), BS_AUTOCHECKBOX | WS_TABSTOP, NU_HIDDEN, hi);
        s->lblPwd = NuMk(h, L"STATIC", Tr(S_PRP_PWD), SS_LEFT, 0, hi);
        s->edPwd = NuMk(h, L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL, NU_PWD, hi);
        s->lblPwd2 = NuMk(h, L"STATIC", Tr(S_PRP_PWD_REPEAT), SS_LEFT, 0, hi);
        s->edPwd2 = NuMk(h, L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL, NU_PWD2, hi);
        s->lblGroups = NuMk(h, L"STATIC", Tr(S_PRP_GROUPS), SS_LEFT, 0, hi);
        s->list = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                                  WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                                  0, 0, 10, 10, h, (HMENU)(INT_PTR)NU_LIST, hi, nullptr);
        ListView_SetExtendedListViewStyle(s->list,
            LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_CHECKBOXES | LVS_EX_DOUBLEBUFFER);
        LVCOLUMNW col = {};
        col.mask = LVCF_TEXT | LVCF_WIDTH;
        col.pszText = const_cast<wchar_t*>(Tr(S_PRP_COL_GROUP));
        col.cx = 300;
        SendMessageW(s->list, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);
        s->status = NuMk(h, L"STATIC", Tr(S_NEW_COL_PWD_RULE), SS_LEFT, 0, hi);
        s->btnOk = NuMk(h, L"BUTTON", Tr(S_NEW_TITLE), BS_DEFPUSHBUTTON | WS_TABSTOP, NU_OK, hi);
        s->btnCancel = NuMk(h, L"BUTTON", Tr(S_PRP_CANCEL), BS_PUSHBUTTON | WS_TABSTOP, NU_CANCEL, hi);
        HWND all[] = { s->lblName, s->edName, s->hint, s->lblFull, s->edFull, s->lblComment, s->edComment,
                       s->cbNever, s->cbHidden, s->lblPwd, s->edPwd, s->lblPwd2, s->edPwd2, s->lblGroups, s->list,
                       s->status, s->btnOk, s->btnCancel };
        for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); ++i) SendMessageW(all[i], WM_SETFONT, (WPARAM)g_font, TRUE);
        for (size_t i = 0; i < s->groups.size(); ++i) {
            const std::wstring shown = DisplayNameOf(s->groups[i]);   // в чекбоксы уходит настоящее имя
            LVITEMW it = {};
            it.mask = LVIF_TEXT;
            it.iItem = (int)i;
            it.pszText = const_cast<wchar_t*>(shown.c_str());
            SendMessageW(s->list, LVM_INSERTITEMW, 0, (LPARAM)&it);
        }
        NuLayout(s);
        return 0;
    }
    case WM_SIZE:
        if (s) NuLayout(s);
        return 0;
    case WM_GETMINMAXINFO: {
        MINMAXINFO* m = reinterpret_cast<MINMAXINFO*>(lp);
        m->ptMinTrackSize.x = 470;
        m->ptMinTrackSize.y = 548;
        return 0;
    }
    case WM_COMMAND:
        if (!s) return 0;
        if (LOWORD(wp) == NU_OK) { NuCreate(s); return 0; }
        if (LOWORD(wp) == NU_CANCEL || LOWORD(wp) == IDCANCEL) {
            s->done = true;
            PostMessageW(h, WM_NU_QUIT, 0, 0);
        }
        return 0;
    case WM_CLOSE:
        if (s) s->done = true;
        PostMessageW(h, WM_NU_QUIT, 0, 0);
        return 0;
    case WM_DESTROY:
        if (s) s->hwnd = nullptr;
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

bool OpenNewUser(HWND owner, const std::vector<std::wstring>& otherUsers, std::wstring& created) {
    static bool reg = false;
    HINSTANCE hi = GetModuleHandleW(nullptr);
    if (!reg) {
        WNDCLASSEXW wc = {};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = NuProc;
        wc.hInstance = hi;
        wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
        wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
        wc.lpszClassName = kNuClass;
        wc.hIcon = AppIcon(FALSE);
        wc.hIconSm = AppIcon(TRUE);
        RegisterClassExW(&wc);
        reg = true;
    }
    NuState st;
    st.taken = otherUsers;
    DWORD ge = 0;
    if (!LoadLocalGroups(st.groups, ge)) {
        MessageBoxW(owner, Fmt(S_EN_GROUPS, (unsigned long)ge).c_str(), Tr(S_ERR_TITLE), MB_ICONERROR);
        return false;
    }
    std::sort(st.groups.begin(), st.groups.end(), [](const std::wstring& a, const std::wstring& b) {
        return _wcsicmp(a.c_str(), b.c_str()) < 0;
    });
    RECT orc = {};
    GetWindowRect(owner, &orc);
    HWND wnd = CreateWindowExW(WS_EX_DLGMODALFRAME, kNuClass, Tr(S_NEW_TITLE),
                               WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | WS_MINIMIZEBOX,
                               orc.left + 60, orc.top + 40, 580, 648, owner, nullptr, hi, &st);
    if (!wnd) return false;
    ShowWindow(wnd, SW_SHOW);
    UpdateWindow(wnd);
    SetFocus(st.edName);
    EnableWindow(owner, FALSE);
    MSG m;
    while (!st.done && GetMessageW(&m, nullptr, 0, 0) > 0) {
        if (m.message == WM_NU_QUIT) break;
        HWND root = GetAncestor(m.hwnd, GA_ROOT);
        if (root == wnd && IsDialogMessageW(wnd, &m)) continue;
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    EnableWindow(owner, TRUE);
    SetActiveWindow(owner);
    DestroyWindow(wnd);
    created = st.created;
    return !created.empty();
}
