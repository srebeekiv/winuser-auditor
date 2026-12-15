#include "aldlg.h"
#include <windows.h>
#include <algorithm>
#include <string>
#include "apply.h"
#include "autologon.h"
#include "common.h"
#include "lang.h"

#define WM_AL_QUIT (WM_APP + 33)
enum { AL_PWD = 701, AL_CHECK = 702, AL_ON = 703, AL_OFF = 704, AL_CLOSE = 705 };
static const wchar_t* kAlClass = L"WuaAutoLogonWnd";

struct AlState {
    HWND hwnd = nullptr, state = nullptr, lblPwd = nullptr, pwd = nullptr, status = nullptr;
    HWND btnCheck = nullptr, btnOn = nullptr, btnOff = nullptr, btnClose = nullptr;
    std::wstring user;
    bool checked = false, done = false, changed = false;
};

static std::wstring AlGet(HWND h) {
    int n = GetWindowTextLengthW(h);
    if (n <= 0) return L"";
    std::wstring s;
    s.resize((size_t)n + 1);
    int got = GetWindowTextW(h, &s[0], n + 1);
    s.resize(got < 0 ? 0 : (size_t)got);
    return s;
}
static bool SameUser(const std::wstring& a, const std::wstring& b) { return _wcsicmp(a.c_str(), b.c_str()) == 0; }
static int AlTextW(HWND h, const wchar_t* t) {
    HDC dc = GetDC(h);
    HFONT old = g_font ? (HFONT)SelectObject(dc, g_font) : nullptr;
    SIZE sz = {};
    GetTextExtentPoint32W(dc, t, lstrlenW(t), &sz);
    if (old) SelectObject(dc, old);
    ReleaseDC(h, dc);
    return sz.cx;
}

std::wstring AutoLogonLine(const std::wstring& user) {
    AutoLogonState al = QueryAutoLogon();
    if (!al.readable) return Tr(S_AL_READFAIL);
    if (!al.enabled) return Tr(S_AL_STATE_OFF);
    return Fmt(S_AL_STATE_ON, al.user.c_str(),
               SameUser(al.user, user) ? Tr(S_AL_OF_ME) : Tr(S_AL_OF_OTHER));
}

static void AlRefresh(AlState* s) {
    std::wstring t = AutoLogonLine(s->user);
    AutoLogonState al = QueryAutoLogon();
    if (al.lsaSecret) t += Tr(S_AL_LSA);
    t += L"\r\n\r\n";
    t += Tr(S_AL_PLAIN);
    SetWindowTextW(s->state, t.c_str());
    EnableWindow(s->btnOn, s->checked);
    EnableWindow(s->btnOff, al.enabled);
}

static void AlLayout(AlState* s) {
    RECT rc;
    GetClientRect(s->hwnd, &rc);
    HDC dc = GetDC(s->hwnd);
    HFONT old = g_font ? (HFONT)SelectObject(dc, g_font) : nullptr;
    SIZE sz = {};
    GetTextExtentPoint32W(dc, L"АаБб", 4, &sz);
    if (old) SelectObject(dc, old);
    ReleaseDC(s->hwnd, dc);
    const int pad = 12, lh = sz.cy + 2, edh = lh + 10, gap = 6;
    int w = rc.right - 2 * pad;
    int y = pad;
    int stateH = lh * 8;
    MoveWindow(s->state, pad, y, w, stateH, TRUE);                    y += stateH + gap;
    MoveWindow(s->lblPwd, pad, y, w, lh, TRUE);                        y += lh + 2;
    MoveWindow(s->pwd, pad, y, w, edh, TRUE);                          y += edh + gap * 2;
    int by = rc.bottom - pad - edh;
    MoveWindow(s->status, pad, by - lh - gap, w, lh, TRUE);
    int wc = AlTextW(s->hwnd, Tr(S_AL_CLOSE)) + 28, wo = AlTextW(s->hwnd, Tr(S_AL_DISABLE)) + 28;
    int we = AlTextW(s->hwnd, Tr(S_AL_ENABLE)) + 28, wk = AlTextW(s->hwnd, Tr(S_AL_CHECK)) + 28;
    MoveWindow(s->btnCheck, pad, by, wk, edh, TRUE);
    MoveWindow(s->btnOn, pad + wk + gap, by, we, edh, TRUE);
    int xr = rc.right - pad;
    MoveWindow(s->btnClose, xr - wc, by, wc, edh, TRUE);                xr -= wc + gap;
    MoveWindow(s->btnOff, xr - wo, by, wo, edh, TRUE);
}

static std::wstring ComputerDomain() {
    wchar_t buf[256] = L"";
    DWORD cb = 256;
    return GetComputerNameW(buf, &cb) ? std::wstring(buf) : L"";
}

static LRESULT CALLBACK AlProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    AlState* s = reinterpret_cast<AlState*>(GetWindowLongPtrW(h, GWLP_USERDATA));
    switch (msg) {
    case WM_CREATE: {
        s = reinterpret_cast<AlState*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(s));
        s->hwnd = h;
        HINSTANCE hi = GetModuleHandleW(nullptr);
        s->state = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_LEFT, 0, 0, 10, 10, h, nullptr, hi, nullptr);
        s->lblPwd = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_LEFT, 0, 0, 10, 10, h, nullptr, hi, nullptr);
        s->pwd = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
                                 0, 0, 10, 10, h, (HMENU)AL_PWD, hi, nullptr);
        s->status = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_LEFT, 0, 0, 10, 10, h, nullptr, hi, nullptr);
        s->btnCheck = CreateWindowExW(0, L"BUTTON", Tr(S_AL_CHECK), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                      0, 0, 10, 10, h, (HMENU)AL_CHECK, hi, nullptr);
        s->btnOn = CreateWindowExW(0, L"BUTTON", Tr(S_AL_ENABLE), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                                   0, 0, 10, 10, h, (HMENU)AL_ON, hi, nullptr);
        s->btnOff = CreateWindowExW(0, L"BUTTON", Tr(S_AL_DISABLE), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                    0, 0, 10, 10, h, (HMENU)AL_OFF, hi, nullptr);
        s->btnClose = CreateWindowExW(0, L"BUTTON", Tr(S_AL_CLOSE), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                      0, 0, 10, 10, h, (HMENU)AL_CLOSE, hi, nullptr);
        HWND all[] = { s->state, s->lblPwd, s->pwd, s->status, s->btnCheck, s->btnOn, s->btnOff, s->btnClose };
        for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); ++i) SendMessageW(all[i], WM_SETFONT, (WPARAM)g_font, TRUE);
        SetWindowTextW(s->lblPwd, Fmt(S_AL_PWD, s->user.c_str()).c_str());
        AlRefresh(s);
        AlLayout(s);
        return 0;
    }
    case WM_SIZE:
        if (s) AlLayout(s);
        return 0;
    case WM_GETMINMAXINFO: {
        MINMAXINFO* m = reinterpret_cast<MINMAXINFO*>(lp);
        m->ptMinTrackSize.x = 470;
        m->ptMinTrackSize.y = 330;
        return 0;
    }
    case WM_CLOSE:
        if (s) { s->done = true; PostMessageW(h, WM_AL_QUIT, 0, 0); }
        return 0;
    case WM_COMMAND:
        if (!s) return 0;
        switch (LOWORD(wp)) {
        case AL_CHECK: {
            std::wstring pwd = AlGet(s->pwd);
            if (pwd.empty()) { SetWindowTextW(s->status, Tr(S_AL_NOPWD)); return 0; }
            DWORD err = 0;
            if (VerifyLogon(s->user, ComputerDomain(), pwd, err)) {
                s->checked = true;
                SetWindowTextW(s->status, Tr(S_AL_VERIFIED));
            } else {
                s->checked = false;
                SetWindowTextW(s->status, Fmt(S_AL_BADPWD, NetErrText(err).c_str(), (unsigned long)err).c_str());
            }
            EnableWindow(s->btnOn, s->checked);
            return 0;
        }
        case AL_ON: {
            std::wstring pwd = AlGet(s->pwd);
            if (!s->checked || pwd.empty()) { SetWindowTextW(s->status, Tr(S_AL_NEEDPWD)); return 0; }
            if (MessageBoxW(h, Fmt(S_AL_CONFIRM_ON, s->user.c_str()).c_str(), Tr(S_AL_TITLE),
                            MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING) != IDYES) return 0;
            DWORD err = 0;
            if (!EnableAutoLogon(s->user, ComputerDomain(), pwd, err)) {
                SetWindowTextW(s->status, Fmt(S_AL_FAIL, (unsigned long)err, NetErrText(err).c_str()).c_str());
                return 0;
            }
            s->changed = true;
            s->checked = false;
            SetWindowTextW(s->pwd, L"");
            SetWindowTextW(s->status, Fmt(S_AL_ON_DONE, s->user.c_str()).c_str());
            AlRefresh(s);
            return 0;
        }
        case AL_OFF: {
            DWORD err = 0;
            if (!DisableAutoLogon(err)) {
                SetWindowTextW(s->status, Fmt(S_AL_FAIL, (unsigned long)err, NetErrText(err).c_str()).c_str());
                return 0;
            }
            s->changed = true;
            s->checked = false;
            SetWindowTextW(s->status, Tr(S_AL_OFF_DONE));
            AlRefresh(s);
            return 0;
        }
        case AL_CLOSE:
        case IDCANCEL:
            s->done = true;
            PostMessageW(h, WM_AL_QUIT, 0, 0);
            return 0;
        }
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

bool OpenAutoLogon(HWND owner, const std::wstring& user) {
    static bool reg = false;
    HINSTANCE hi = GetModuleHandleW(nullptr);
    if (!reg) {
        WNDCLASSEXW wc = {};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = AlProc;
        wc.hInstance = hi;
        wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
        wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
        wc.lpszClassName = kAlClass;
        wc.hIcon = AppIcon(FALSE);
        wc.hIconSm = AppIcon(TRUE);
        RegisterClassExW(&wc);
        reg = true;
    }
    AlState st;
    st.user = user;
    RECT orc = {};
    GetWindowRect(owner, &orc);
    HWND wnd = CreateWindowExW(WS_EX_DLGMODALFRAME, kAlClass, Tr(S_AL_TITLE),
                               WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | WS_MINIMIZEBOX,
                               orc.left + 80, orc.top + 60, 560, 400, owner, nullptr, hi, &st);
    if (!wnd) return false;
    ShowWindow(wnd, SW_SHOW);
    UpdateWindow(wnd);
    SetFocus(st.pwd);
    EnableWindow(owner, FALSE);
    MSG m;
    while (!st.done && GetMessageW(&m, nullptr, 0, 0) > 0) {
        if (m.message == WM_AL_QUIT) break;
        HWND root = GetAncestor(m.hwnd, GA_ROOT);
        if (root == wnd && IsDialogMessageW(wnd, &m)) continue;
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    EnableWindow(owner, TRUE);
    SetActiveWindow(owner);
    DestroyWindow(wnd);
    return st.changed;
}
