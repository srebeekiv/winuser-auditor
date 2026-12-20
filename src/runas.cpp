#include "runas.h"

#include <windows.h>
#include <wincrypt.h>

#include <string>
#include <vector>

#include "apply.h"
#include "common.h"
#include "lang.h"
#include "settings.h"

#define WM_RA_QUIT (WM_APP + 34)
enum { RA_PWD = 801, RA_REMEMBER = 802, RA_RUN = 803, RA_FORGET = 804, RA_CANCEL = 805 };
static const wchar_t* kRaClass = L"WuaRunAsCmdWnd";
static const wchar_t* kRaSec = L"runas";

// ---------- хранение пароля: DPAPI + hex в ini ----------

static std::wstring Lower(const std::wstring& s) {
    std::wstring r = s;
    if (!r.empty()) CharLowerBuffW(&r[0], (DWORD)r.size());
    return r;
}

static std::wstring KeyFor(const std::wstring& user) { return L"pw." + Lower(user); }

static std::wstring ToHex(const BYTE* p, DWORD n) {
    static const wchar_t d[] = L"0123456789abcdef";
    std::wstring s;
    s.reserve(n * 2);
    for (DWORD i = 0; i < n; ++i) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
    return s;
}

static int HexVal(wchar_t c) {
    if (c >= L'0' && c <= L'9') return c - L'0';
    if (c >= L'a' && c <= L'f') return c - L'a' + 10;
    if (c >= L'A' && c <= L'F') return c - L'A' + 10;
    return -1;
}

static bool FromHex(const std::wstring& s, std::vector<BYTE>& out) {
    out.clear();
    if (s.empty() || (s.size() & 1)) return false;
    for (size_t i = 0; i < s.size(); i += 2) {
        int a = HexVal(s[i]), b = HexVal(s[i + 1]);
        if (a < 0 || b < 0) return false;
        out.push_back((BYTE)(a * 16 + b));
    }
    return true;
}

// «Энтропия» привязывает блок к имени учётки: скопированная в чужую строку ini запись не подойдёт.
static std::wstring Entropy(const std::wstring& user) { return L"winuser-auditor:runas:" + Lower(user); }

static void Wipe(std::wstring& s) {
    if (!s.empty()) SecureZeroMemory(&s[0], s.size() * sizeof(wchar_t));
    s.clear();
}

bool RunAsHasSaved(const std::wstring& user) { return !IniGetStr(kRaSec, KeyFor(user).c_str()).empty(); }

static bool SavePassword(const std::wstring& user, const std::wstring& pwd, DWORD& err) {
    std::wstring ent = Entropy(user);
    DATA_BLOB in = { (DWORD)(pwd.size() * sizeof(wchar_t)), (BYTE*)pwd.c_str() };
    DATA_BLOB e = { (DWORD)(ent.size() * sizeof(wchar_t)), (BYTE*)ent.c_str() };
    DATA_BLOB out = {};
    if (!CryptProtectData(&in, L"winuser-auditor", &e, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        err = GetLastError();
        return false;
    }
    const bool ok = IniSetStr(kRaSec, KeyFor(user).c_str(), ToHex(out.pbData, out.cbData).c_str());
    err = ok ? 0 : GetLastError();
    LocalFree(out.pbData);
    return ok;
}

static bool LoadPassword(const std::wstring& user, std::wstring& pwd, DWORD& err) {
    std::vector<BYTE> raw;
    if (!FromHex(IniGetStr(kRaSec, KeyFor(user).c_str()), raw)) { err = ERROR_INVALID_DATA; return false; }
    std::wstring ent = Entropy(user);
    DATA_BLOB in = { (DWORD)raw.size(), &raw[0] };
    DATA_BLOB e = { (DWORD)(ent.size() * sizeof(wchar_t)), (BYTE*)ent.c_str() };
    DATA_BLOB out = {};
    if (!CryptUnprotectData(&in, nullptr, &e, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        err = GetLastError();
        return false;
    }
    pwd.assign(reinterpret_cast<const wchar_t*>(out.pbData), out.cbData / sizeof(wchar_t));
    SecureZeroMemory(out.pbData, out.cbData);
    LocalFree(out.pbData);
    err = 0;
    return true;
}

static bool ForgetPassword(const std::wstring& user) { return IniSetStr(kRaSec, KeyFor(user).c_str(), nullptr); }

// ---------- запуск ----------

static bool LaunchCmd(const std::wstring& user, const std::wstring& pwd, const std::wstring& sysDir, DWORD& err) {
    const std::wstring exe = sysDir + L"cmd.exe";
    std::wstring cmdline = L"\"" + exe + L"\"";
    std::wstring title = L"CMD: " + user;
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.lpTitle = &title[0];
    PROCESS_INFORMATION pi = {};
    // Локальная учётка: домен «.». Профиль грузим, как это делает runas /user. Рабочий каталог —
    // System32, как у runas. CREATE_NEW_CONSOLE обязателен: у нас GUI-процесс, консоли нет.
    if (!CreateProcessWithLogonW(user.c_str(), L".", pwd.c_str(), LOGON_WITH_PROFILE, exe.c_str(), &cmdline[0],
                                 CREATE_NEW_CONSOLE, nullptr, sysDir.c_str(), &si, &pi)) {
        err = GetLastError();
        return false;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    err = 0;
    return true;
}

// ---------- диалог ----------

struct RaState {
    HWND hwnd = nullptr, info = nullptr, lbl = nullptr, pwd = nullptr, remember = nullptr, status = nullptr;
    HWND btnRun = nullptr, btnForget = nullptr, btnCancel = nullptr;
    std::wstring user, sysDir;
    bool saved = false, done = false, launched = false;
};

static std::wstring RaGet(HWND h) {
    int n = GetWindowTextLengthW(h);
    if (n <= 0) return L"";
    std::wstring s;
    s.resize((size_t)n + 1);
    int got = GetWindowTextW(h, &s[0], n + 1);
    s.resize(got < 0 ? 0 : (size_t)got);
    return s;
}

static int RaTextW(HWND h, const wchar_t* t) {
    HDC dc = GetDC(h);
    HFONT old = g_font ? (HFONT)SelectObject(dc, g_font) : nullptr;
    SIZE sz = {};
    GetTextExtentPoint32W(dc, t, lstrlenW(t), &sz);
    if (old) SelectObject(dc, old);
    ReleaseDC(h, dc);
    return sz.cx;
}

static void RaRefresh(RaState* s) {
    s->saved = RunAsHasSaved(s->user);
    std::wstring t = Tr(s->saved ? S_CMD_SAVED_YES : S_CMD_SAVED_NO);
    t += L"\r\n\r\n";
    t += Tr(S_CMD_HINT);
    SetWindowTextW(s->info, t.c_str());
    EnableWindow(s->btnForget, s->saved);
    SendMessageW(s->remember, BM_SETCHECK, s->saved ? BST_CHECKED : BST_UNCHECKED, 0);
}

static void RaLayout(RaState* s) {
    RECT rc;
    GetClientRect(s->hwnd, &rc);
    HDC dc = GetDC(s->hwnd);
    HFONT old = g_font ? (HFONT)SelectObject(dc, g_font) : nullptr;
    SIZE sz = {};
    GetTextExtentPoint32W(dc, L"АаБб", 4, &sz);
    if (old) SelectObject(dc, old);
    ReleaseDC(s->hwnd, dc);
    const int pad = 12, lh = sz.cy + 2, edh = lh + 10, gap = 6;
    const int w = rc.right - 2 * pad;
    int y = pad;
    const int infoH = lh * 7;
    MoveWindow(s->info, pad, y, w, infoH, TRUE);                 y += infoH + gap;
    MoveWindow(s->lbl, pad, y, w, lh, TRUE);                     y += lh + 2;
    MoveWindow(s->pwd, pad, y, w, edh, TRUE);                    y += edh + gap;
    MoveWindow(s->remember, pad, y, w, lh + 4, TRUE);
    const int by = rc.bottom - pad - edh;
    MoveWindow(s->status, pad, by - 2 * lh - gap, w, 2 * lh, TRUE);
    const int wr = RaTextW(s->hwnd, Tr(S_CMD_RUN)) + 28, wf = RaTextW(s->hwnd, Tr(S_CMD_FORGET)) + 28,
              wc = RaTextW(s->hwnd, Tr(S_CMD_CANCEL)) + 28;
    MoveWindow(s->btnRun, pad, by, wr, edh, TRUE);
    MoveWindow(s->btnForget, pad + wr + gap, by, wf, edh, TRUE);
    MoveWindow(s->btnCancel, rc.right - pad - wc, by, wc, edh, TRUE);
}

static void RaRun(RaState* s) {
    std::wstring use = RaGet(s->pwd);
    const std::wstring typed = use;
    bool usedSaved = false;
    DWORD err = 0;
    if (use.empty()) {
        if (!s->saved) { SetWindowTextW(s->status, Tr(S_CMD_NOPWD)); return; }
        if (!LoadPassword(s->user, use, err)) {
            SetWindowTextW(s->status, Fmt(S_CMD_LOADFAIL, (unsigned long)err).c_str());
            return;
        }
        usedSaved = true;
    }
    if (!LaunchCmd(s->user, use, s->sysDir, err)) {
        Wipe(use);
        SetWindowTextW(s->status, Fmt(S_CMD_FAIL, NetErrText(err).c_str(), (unsigned long)err).c_str());
        return;
    }
    // Пароль запоминаем только после успешного запуска: неверный пароль в ini не попадёт.
    if (!usedSaved && !typed.empty() && SendMessageW(s->remember, BM_GETCHECK, 0, 0) == BST_CHECKED) {
        if (!SavePassword(s->user, use, err))
            MessageBoxW(s->hwnd, Fmt(S_CMD_SAVEFAIL, (unsigned long)err).c_str(), Tr(S_CMD_TITLE), MB_OK | MB_ICONWARNING);
    }
    Wipe(use);
    SetWindowTextW(s->pwd, L"");
    s->launched = true;
    s->done = true;
    PostMessageW(s->hwnd, WM_RA_QUIT, 0, 0);
}

static LRESULT CALLBACK RaProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    RaState* s = reinterpret_cast<RaState*>(GetWindowLongPtrW(h, GWLP_USERDATA));
    switch (msg) {
    case WM_CREATE: {
        s = reinterpret_cast<RaState*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(s));
        s->hwnd = h;
        HINSTANCE hi = GetModuleHandleW(nullptr);
        s->info = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_LEFT, 0, 0, 10, 10, h, nullptr, hi, nullptr);
        s->lbl = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_LEFT, 0, 0, 10, 10, h, nullptr, hi, nullptr);
        s->pwd = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
                                 0, 0, 10, 10, h, (HMENU)RA_PWD, hi, nullptr);
        s->remember = CreateWindowExW(0, L"BUTTON", Tr(S_CMD_REMEMBER), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                                      0, 0, 10, 10, h, (HMENU)RA_REMEMBER, hi, nullptr);
        s->status = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_LEFT, 0, 0, 10, 10, h, nullptr, hi, nullptr);
        s->btnRun = CreateWindowExW(0, L"BUTTON", Tr(S_CMD_RUN), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                                    0, 0, 10, 10, h, (HMENU)RA_RUN, hi, nullptr);
        s->btnForget = CreateWindowExW(0, L"BUTTON", Tr(S_CMD_FORGET), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                       0, 0, 10, 10, h, (HMENU)RA_FORGET, hi, nullptr);
        s->btnCancel = CreateWindowExW(0, L"BUTTON", Tr(S_CMD_CANCEL), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                       0, 0, 10, 10, h, (HMENU)RA_CANCEL, hi, nullptr);
        HWND all[] = { s->info, s->lbl, s->pwd, s->remember, s->status, s->btnRun, s->btnForget, s->btnCancel };
        for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); ++i) SendMessageW(all[i], WM_SETFONT, (WPARAM)g_font, TRUE);
        SetWindowTextW(s->lbl, Fmt(S_CMD_PWD, s->user.c_str()).c_str());
        RaRefresh(s);
        RaLayout(s);
        return 0;
    }
    case WM_SIZE:
        if (s) RaLayout(s);
        return 0;
    case WM_GETMINMAXINFO: {
        MINMAXINFO* m = reinterpret_cast<MINMAXINFO*>(lp);
        m->ptMinTrackSize.x = 470;
        m->ptMinTrackSize.y = 330;
        return 0;
    }
    case WM_CLOSE:
        if (s) { s->done = true; PostMessageW(h, WM_RA_QUIT, 0, 0); }
        return 0;
    case WM_COMMAND:
        if (!s) return 0;
        switch (LOWORD(wp)) {
        case IDOK:
        case RA_RUN:
            RaRun(s);
            return 0;
        case RA_FORGET:
            ForgetPassword(s->user);
            RaRefresh(s);
            SetWindowTextW(s->status, Tr(S_CMD_FORGOT));
            return 0;
        case RA_CANCEL:
        case IDCANCEL:
            s->done = true;
            PostMessageW(h, WM_RA_QUIT, 0, 0);
            return 0;
        }
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

bool OpenRunAsCmd(HWND owner, const std::wstring& user, const std::wstring& sysDir) {
    static bool reg = false;
    HINSTANCE hi = GetModuleHandleW(nullptr);
    if (!reg) {
        WNDCLASSEXW wc = {};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = RaProc;
        wc.hInstance = hi;
        wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
        wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
        wc.lpszClassName = kRaClass;
        wc.hIcon = AppIcon(FALSE);
        wc.hIconSm = AppIcon(TRUE);
        RegisterClassExW(&wc);
        reg = true;
    }
    RaState st;
    st.user = user;
    st.sysDir = sysDir;
    RECT orc = {};
    GetWindowRect(owner, &orc);
    HWND wnd = CreateWindowExW(WS_EX_DLGMODALFRAME, kRaClass, Tr(S_CMD_TITLE),
                               WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | WS_MINIMIZEBOX,
                               orc.left + 80, orc.top + 60, 560, 400, owner, nullptr, hi, &st);
    if (!wnd) return false;
    ShowWindow(wnd, SW_SHOW);
    UpdateWindow(wnd);
    SetFocus(st.pwd);
    EnableWindow(owner, FALSE);
    MSG m;
    while (!st.done && GetMessageW(&m, nullptr, 0, 0) > 0) {
        if (m.message == WM_RA_QUIT) break;
        HWND root = GetAncestor(m.hwnd, GA_ROOT);
        if (root == wnd && IsDialogMessageW(wnd, &m)) continue;
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    EnableWindow(owner, TRUE);
    SetActiveWindow(owner);
    DestroyWindow(wnd);
    return st.launched;
}
