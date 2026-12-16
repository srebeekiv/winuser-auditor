#include "props.h"
#include "wellknown.h"
#include "hide.h"
#include <commctrl.h>
#include <lm.h>
#include <algorithm>
#include <string>
#include <vector>
#include "common.h"
#include "apply.h"
#include "patch.h"

#define WM_PROPS_QUIT (WM_APP + 31)

enum {
    ID_NAME = 201, ID_FULL, ID_COMMENT, ID_DISABLE, ID_UNLOCK, ID_NEVER, ID_HIDDEN, ID_PWDON, ID_PWD1, ID_PWD2,
    ID_LIST = 400, ID_OK = 1, ID_CANCEL = 3      // IDOK==1, IDCANCEL==2 — свои id не совпадаем
};
static const wchar_t* kClass = L"WuaPropsWnd";

struct PState {
    HWND hwnd = nullptr, lblName = nullptr, edName = nullptr, hint = nullptr;
    HWND lblFull = nullptr, edFull = nullptr, lblComment = nullptr, edComment = nullptr;
    HWND cbDisable = nullptr, cbUnlock = nullptr, cbNever = nullptr, cbHidden = nullptr,
         cbPwdOn = nullptr;
    HWND lblPwd = nullptr, edPwd1 = nullptr, lblPwd2 = nullptr, edPwd2 = nullptr;
    HWND lblGroups = nullptr, list = nullptr, status = nullptr, btnOk = nullptr, btnCancel = nullptr;
    Current cur;
    std::wstring sid, adminGroup;
    std::vector<std::wstring> groups;    // все локальные группы машины
    std::vector<std::wstring> taken;     // имена других учётных записей
    bool changed = false, done = false;
};

static std::wstring Lower(std::wstring s) {
    if (!s.empty()) CharLowerBuffW(&s[0], (DWORD)s.size());
    return s;
}
static bool SameI(const std::wstring& a, const std::wstring& b) { return Lower(a) == Lower(b); }

static std::wstring GetText(HWND h) {
    int n = GetWindowTextLengthW(h);
    if (n <= 0) return L"";
    std::wstring s;
    s.resize((size_t)n + 1);
    int got = GetWindowTextW(h, &s[0], n + 1);
    s.resize(got < 0 ? 0 : (size_t)got);
    return s;
}
static bool Checked(HWND h) { return SendMessageW(h, BM_GETCHECK, 0, 0) == BST_CHECKED; }
static void SetCheck(HWND h, bool on) { SendMessageW(h, BM_SETCHECK, on ? BST_CHECKED : BST_UNCHECKED, 0); }

static int TextW(HWND h, const wchar_t* s) {
    HDC dc = GetDC(h);
    HFONT old = g_font ? (HFONT)SelectObject(dc, g_font) : nullptr;
    SIZE sz = {};
    GetTextExtentPoint32W(dc, s, lstrlenW(s), &sz);
    if (old) SelectObject(dc, old);
    ReleaseDC(h, dc);
    return sz.cx;
}

static const wchar_t* NameErrKey(NameErr e) {
    switch (e) {
    case NAME_EMPTY: return Tr(S_EN_NAME_EMPTY);
    case NAME_TOO_LONG: return Tr(S_EN_NAME_LONG);
    case NAME_BAD_CHAR: return Tr(S_EN_NAME_CHAR);
    case NAME_TRAILING_DOT: return Tr(S_EN_NAME_DOT);
    case NAME_SPACE_EDGE: return Tr(S_EN_NAME_SPACE);
    default: return Tr(S_EN_NAME_TAKEN);
    }
}

static void EnablePwds(PState* s) {
    bool on = Checked(s->cbPwdOn);
    EnableWindow(s->edPwd1, on);
    EnableWindow(s->edPwd2, on);
}

static HWND Mk(HWND h, const wchar_t* cls, const wchar_t* text, DWORD style, int id, HINSTANCE hi) {
    return CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 10, 10, h,
                           (HMENU)(INT_PTR)id, hi, nullptr);
}

static Desired Collect(PState* s) {
    Desired d;
    d.name = GetText(s->edName);
    d.fullName = GetText(s->edFull);
    d.comment = GetText(s->edComment);
    d.disable = Checked(s->cbDisable);
    d.unlock = Checked(s->cbUnlock);
    d.neverExpires = Checked(s->cbNever);
    d.hidden = Checked(s->cbHidden);
    d.wantPassword = Checked(s->cbPwdOn);
    d.pwd1 = GetText(s->edPwd1);
    d.pwd2 = GetText(s->edPwd2);
    int n = ListView_GetItemCount(s->list);
    for (int i = 0; i < n; ++i)
        if (ListView_GetCheckState(s->list, i)) d.groups.push_back(s->groups[i]);
    // группы вне списка (появились, пока окно открыто) оставляем как есть — не удаляем
    for (size_t i = 0; i < s->cur.groups.size(); ++i) {
        bool inList = false, inNew = false;
        for (size_t k = 0; k < s->groups.size(); ++k) if (SameI(s->groups[k], s->cur.groups[i])) inList = true;
        for (size_t k = 0; k < d.groups.size(); ++k) if (SameI(d.groups[k], s->cur.groups[i])) inNew = true;
        if (!inList && !inNew) d.groups.push_back(s->cur.groups[i]);
    }
    return d;
}

static StrId OpLabel(int op) {
    switch (op) {
    case OP_RENAME: return S_OP_RENAME;
    case OP_FULLNAME: return S_OP_FULLNAME;
    case OP_COMMENT: return S_OP_COMMENT;
    case OP_FLAGS: return S_OP_FLAGS;
    case OP_PASSWORD: return S_OP_PASSWORD;
    case OP_GROUP_ADD: return S_OP_GROUP_ADD;
    case OP_HIDE_SET: return S_OP_HIDE_SET;
    case OP_HIDE_DEL: return S_OP_HIDE_DEL;
    case OP_HIDE_MOVE: return S_OP_HIDE_MOVE;
    default: return S_OP_GROUP_DEL;
    }
}

static std::wstring Preview(const Patch& p, const PState* s) {
    std::wstring t = Tr(S_PRJ_HEAD);
    for (size_t i = 0; i < p.size(); ++i) {
        const PatchItem& it = p[i];
        std::wstring line;
        switch (it.op) {
        case OP_RENAME:   line = Fmt(S_PRJ_RENAME, s->cur.name.c_str(), it.value.c_str()); break;
        case OP_FULLNAME: line = Fmt(S_PRJ_FULLNAME, it.value.c_str()); break;
        case OP_COMMENT:  line = Fmt(S_PRJ_COMMENT, it.value.c_str()); break;
        case OP_PASSWORD: line = Tr(S_PRJ_PASSWORD); break;
        // в Force EN показываем английское имя, но рядом настоящее: применяется именно оно
        case OP_GROUP_ADD: line = Fmt(S_PRJ_GROUP_ADD, DisplayNamePair(it.group).c_str()); break;
        case OP_GROUP_DEL: line = Fmt(S_PRJ_GROUP_DEL, DisplayNamePair(it.group).c_str()); break;
        case OP_HIDE_SET: line = Tr(S_PRJ_HIDE_SET); break;
        case OP_HIDE_DEL: line = Tr(S_PRJ_HIDE_DEL); break;
        case OP_HIDE_MOVE: line = Fmt(S_PRJ_HIDE_MOVE, it.value.c_str()); break;
        case OP_FLAGS: {
            std::vector<std::wstring> f = FlagDiff(it.flagsOld, it.flags);
            for (size_t k = 0; k < f.size(); ++k) {
                const std::wstring& key = f[k];
                StrId id = key == L"disable" ? S_PRJ_DISABLE : key == L"enable" ? S_PRJ_ENABLE
                           : key == L"never" ? S_PRJ_NEVER : key == L"expires" ? S_PRJ_EXPIRES : S_PRJ_UNLOCK;
                if (k) line += L", ";
                line += Tr(id);
            }
            break;
        }
        }
        t += L"\r\n• " + line;
    }
    if (PatchRisky(p, s->cur, s->adminGroup)) t += L"\r\n\r\n" + std::wstring(Tr(S_PRJ_RISKY));
    t += L"\r\n" + std::wstring(Tr(S_PRJ_UNDO));
    return t;
}

static void Report(PState* s, const Patch& p, const std::vector<OpError>& errs) {
    std::wstring head;
    if (errs.empty()) head = Tr(S_ST_ALL_OK);
    else if (errs.size() == p.size()) head = Fmt(S_ST_FAILED, (int)errs.size());
    else head = Fmt(S_ST_PARTIAL, (int)errs.size());
    std::wstring t = head + L"\r\n";
    for (size_t i = 0; i < errs.size(); ++i)
        t += std::wstring(L"• ") + Fmt(S_ST_OP_FAIL, Tr(OpLabel(errs[i].op)),
                                       NetErrText(errs[i].code).c_str(), (unsigned long)errs[i].code) + L"\r\n";
    MessageBoxW(s->hwnd, t.c_str(), Fmt(S_PRP_TITLE, s->cur.name.c_str()).c_str(),
                errs.empty() ? MB_OK | MB_ICONINFORMATION : MB_OK | MB_ICONERROR);
}

static void DoApply(PState* s) {
    Desired d = Collect(s);
    if (!SameI(d.name, s->cur.name)) {
        wchar_t bad = 0;
        NameErr e = CheckAccountName(d.name, &bad);
        if (e == NAME_BAD_CHAR) { SetWindowTextW(s->status, Fmt(S_EN_NAME_CHAR, bad).c_str()); return; }
        if (e != NAME_OK) { SetWindowTextW(s->status, NameErrKey(e)); return; }
        std::vector<std::wstring> taken = s->taken;
        for (size_t i = 0; i < s->groups.size(); ++i) taken.push_back(s->groups[i]);
        if (NameTaken(d.name, taken)) { SetWindowTextW(s->status, NameErrKey(NAME_TAKEN)); return; }
    }
    if (d.wantPassword) {
        if (d.pwd1.empty() || d.pwd2.empty()) { SetWindowTextW(s->status, Tr(S_EN_PWD_EMPTY)); return; }
        if (d.pwd1 != d.pwd2) { SetWindowTextW(s->status, Tr(S_EN_PWD_MISMATCH)); return; }
    }
    Patch p = BuildPatch(s->cur, d);
    if (p.empty()) { SetWindowTextW(s->status, Tr(S_PRJ_NONE)); return; }
    std::wstring q = Preview(p, s) + L"\r\n\r\n" + Fmt(S_PRJ_CONFIRM, s->cur.name.c_str());
    bool risky = PatchRisky(p, s->cur, s->adminGroup);
    if (MessageBoxW(s->hwnd, q.c_str(), Tr(S_PRP_APPLY),
                    MB_YESNO | MB_DEFBUTTON2 | (risky ? MB_ICONWARNING : MB_ICONQUESTION)) != IDYES)
        return;
    std::vector<OpError> errs;
    ApplyPatch(s->cur.name, s->sid, p, errs);
    Report(s, p, errs);
    if (errs.empty()) {
        s->changed = true;
        s->done = true;
        PostMessageW(s->hwnd, WM_PROPS_QUIT, 0, 0);
        return;
    }
    s->changed = errs.size() < p.size();
    std::wstring t;
    for (size_t i = 0; i < errs.size(); ++i)
        t += (i ? L";  " : L"") + std::wstring(Tr(OpLabel(errs[i].op))) + L" — " + NetErrText(errs[i].code);
    SetWindowTextW(s->status, t.c_str());
}

static void Layout(PState* s) {
    RECT rc;
    GetClientRect(s->hwnd, &rc);
    HDC dc = GetDC(s->hwnd);
    HFONT old = g_font ? (HFONT)SelectObject(dc, g_font) : nullptr;
    SIZE sz = {};
    GetTextExtentPoint32W(dc, L"АаБб", 4, &sz);
    if (old) SelectObject(dc, old);
    ReleaseDC(s->hwnd, dc);
    const int pad = 10, lh = sz.cy + 2, edh = lh + 10, gap = 6, cbh = lh + 6;
    int w = rc.right - 2 * pad;
    int half = w / 2 - gap / 2;
    int y = pad;
    int by = rc.bottom - pad - edh;
    int bw = TextW(s->hwnd, Tr(S_PRP_APPLY)) + 30, cw = TextW(s->hwnd, Tr(S_PRP_CANCEL)) + 30;
    MoveWindow(s->btnOk, rc.right - pad - bw, by, bw, edh, TRUE);
    MoveWindow(s->btnCancel, rc.right - pad - bw - gap - cw, by, cw, edh, TRUE);
    int statusTop = by - gap - lh * 2;
    MoveWindow(s->status, pad, statusTop, w, lh * 2, TRUE);
    int listBottom = statusTop - gap;
    MoveWindow(s->lblName, pad, y, w, lh, TRUE);                            y += lh + 2;
    MoveWindow(s->edName, pad, y, half, edh, TRUE);                         y += edh + 2;
    MoveWindow(s->hint, pad, y, w, lh * 2, TRUE);                           y += lh * 2 + gap;
    MoveWindow(s->lblFull, pad, y, w, lh, TRUE);                            y += lh + 2;
    MoveWindow(s->edFull, pad, y, w, edh, TRUE);                            y += edh + gap;
    MoveWindow(s->lblComment, pad, y, w, lh, TRUE);                         y += lh + 2;
    MoveWindow(s->edComment, pad, y, w, edh, TRUE);                         y += edh + gap + 2;
    MoveWindow(s->cbDisable, pad, y, w, cbh, TRUE);                         y += cbh + 2;
    int uh = IsWindowVisible(s->cbUnlock) ? cbh + 2 : 0;
    MoveWindow(s->cbUnlock, pad, y, w, cbh, TRUE);                          y += uh;
    MoveWindow(s->cbNever, pad, y, w, cbh, TRUE);                           y += cbh + 2;
    MoveWindow(s->cbHidden, pad, y, w, cbh, TRUE);                          y += cbh + 2;
    MoveWindow(s->cbPwdOn, pad, y, w, cbh, TRUE);                           y += cbh + 2;
    MoveWindow(s->lblPwd, pad, y, half, lh, TRUE);
    MoveWindow(s->lblPwd2, pad + half + gap, y, half, lh, TRUE);            y += lh + 2;
    MoveWindow(s->edPwd1, pad, y, half, edh, TRUE);
    MoveWindow(s->edPwd2, pad + half + gap, y, half, edh, TRUE);            y += edh + gap + 2;
    MoveWindow(s->lblGroups, pad, y, w, lh, TRUE);                          y += lh + 2;
    MoveWindow(s->list, pad, y, w, listBottom - pad - y, TRUE);
}

static LRESULT CALLBACK PropsProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    PState* s = reinterpret_cast<PState*>(GetWindowLongPtrW(h, GWLP_USERDATA));
    switch (msg) {
    case WM_CREATE: {
        s = reinterpret_cast<PState*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(s));
        s->hwnd = h;
        HINSTANCE hi = GetModuleHandleW(nullptr);
        s->lblName = Mk(h, L"STATIC", Tr(S_PRP_NAME), SS_LEFT, 0, hi);
        s->edName = Mk(h, L"EDIT", s->cur.name.c_str(), WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, ID_NAME, hi);
        s->hint = Mk(h, L"STATIC", Tr(S_PRP_NAME_HINT), SS_LEFT, 0, hi);
        s->lblFull = Mk(h, L"STATIC", Tr(S_PRP_FULL), SS_LEFT, 0, hi);
        s->edFull = Mk(h, L"EDIT", s->cur.fullName.c_str(), WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, ID_FULL, hi);
        s->lblComment = Mk(h, L"STATIC", Tr(S_PRP_COMMENT), SS_LEFT, 0, hi);
        s->edComment = Mk(h, L"EDIT", s->cur.comment.c_str(), WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, ID_COMMENT, hi);
        s->cbDisable = Mk(h, L"BUTTON", Tr(S_PRP_DISABLE), BS_AUTOCHECKBOX | WS_TABSTOP, ID_DISABLE, hi);
        s->cbUnlock = Mk(h, L"BUTTON", Tr(S_PRP_UNLOCK), BS_AUTOCHECKBOX | WS_TABSTOP, ID_UNLOCK, hi);
        s->cbNever = Mk(h, L"BUTTON", Tr(S_PRP_NEVER), BS_AUTOCHECKBOX | WS_TABSTOP, ID_NEVER, hi);
        s->cbHidden = Mk(h, L"BUTTON", Tr(S_PRP_HIDDEN), BS_AUTOCHECKBOX | WS_TABSTOP, ID_HIDDEN, hi);
        s->cbPwdOn = Mk(h, L"BUTTON", Tr(S_PRP_PWD_SET), BS_AUTOCHECKBOX | WS_TABSTOP, ID_PWDON, hi);
        s->lblPwd = Mk(h, L"STATIC", Tr(S_PRP_PWD), SS_LEFT, 0, hi);
        s->edPwd1 = Mk(h, L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL, ID_PWD1, hi);
        s->lblPwd2 = Mk(h, L"STATIC", Tr(S_PRP_PWD_REPEAT), SS_LEFT, 0, hi);
        s->edPwd2 = Mk(h, L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL, ID_PWD2, hi);
        s->lblGroups = Mk(h, L"STATIC", Tr(S_PRP_GROUPS), SS_LEFT, 0, hi);
        s->list = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                                  WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                                  0, 0, 10, 10, h, (HMENU)(INT_PTR)ID_LIST, hi, nullptr);
        ListView_SetExtendedListViewStyle(s->list,
            LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_CHECKBOXES | LVS_EX_DOUBLEBUFFER);
        LVCOLUMNW col = {};
        col.mask = LVCF_TEXT | LVCF_WIDTH;
        col.pszText = const_cast<wchar_t*>(Tr(S_PRP_COL_GROUP));
        col.cx = 300;
        SendMessageW(s->list, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);
        s->status = Mk(h, L"STATIC", L"", SS_LEFT, 0, hi);
        s->btnOk = Mk(h, L"BUTTON", Tr(S_PRP_APPLY), BS_DEFPUSHBUTTON | WS_TABSTOP, ID_OK, hi);
        s->btnCancel = Mk(h, L"BUTTON", Tr(S_PRP_CANCEL), BS_PUSHBUTTON | WS_TABSTOP, ID_CANCEL, hi);
        HWND all[] = { s->lblName, s->edName, s->hint, s->lblFull, s->edFull, s->lblComment, s->edComment,
                       s->cbDisable, s->cbUnlock, s->cbNever, s->cbHidden, s->cbPwdOn, s->lblPwd, s->edPwd1, s->lblPwd2,
                       s->edPwd2, s->lblGroups, s->list, s->status, s->btnOk, s->btnCancel };
        for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); ++i) SendMessageW(all[i], WM_SETFONT, (WPARAM)g_font, TRUE);
        bool locked = (s->cur.flags & UF_LOCKOUT) != 0;
        SetCheck(s->cbDisable, (s->cur.flags & UF_ACCOUNTDISABLE) != 0);
        SetCheck(s->cbNever, (s->cur.flags & UF_DONT_EXPIRE_PASSWD) != 0);
        SetCheck(s->cbHidden, s->cur.hidden);
        SetCheck(s->cbUnlock, locked);
        if (!locked) ShowWindow(s->cbUnlock, SW_HIDE);
        for (size_t i = 0; i < s->groups.size(); ++i) {
            const std::wstring shown = DisplayNameOf(s->groups[i]);   // вектор остаётся с настоящими именами
            LVITEMW it = {};
            it.mask = LVIF_TEXT;
            it.iItem = (int)i;
            it.pszText = const_cast<wchar_t*>(shown.c_str());
            SendMessageW(s->list, LVM_INSERTITEMW, 0, (LPARAM)&it);
            bool in = false;
            for (size_t k = 0; k < s->cur.groups.size(); ++k) if (SameI(s->cur.groups[k], s->groups[i])) in = true;
            ListView_SetCheckState(s->list, (int)i, in);
        }
        ListView_SetColumnWidth(s->list, 0, 300);
        EnablePwds(s);
        Layout(s);
        return 0;
    }
    case WM_SIZE:
        if (s) Layout(s);
        return 0;
    case WM_GETMINMAXINFO: {
        MINMAXINFO* m = reinterpret_cast<MINMAXINFO*>(lp);
        m->ptMinTrackSize.x = 470;
        m->ptMinTrackSize.y = 574;
        return 0;
    }
    case WM_COMMAND:
        if (!s) return 0;
        switch (LOWORD(wp)) {
        case ID_OK:
            DoApply(s);
            return 0;
        case ID_PWDON:
            EnablePwds(s);
            return 0;
        case ID_PWD1:
            if (HIWORD(wp) == EN_CHANGE && !Checked(s->cbPwdOn)) {
                SetCheck(s->cbPwdOn, true);
                EnablePwds(s);
            }
            return 0;
        case ID_CANCEL:
        case IDCANCEL:
            s->done = true;
            PostMessageW(h, WM_PROPS_QUIT, 0, 0);
            return 0;
        }
        return 0;
    case WM_CLOSE:
        if (s) s->done = true;
        PostMessageW(h, WM_PROPS_QUIT, 0, 0);
        return 0;
    case WM_DESTROY:
        if (s) s->hwnd = nullptr;
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

bool OpenUserProps(HWND owner, const UserInfo& u, const std::vector<std::wstring>& otherUsers) {
    static bool reg = false;
    HINSTANCE hi = GetModuleHandleW(nullptr);
    if (!reg) {
        WNDCLASSEXW wc = {};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = PropsProc;
        wc.hInstance = hi;
        wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
        wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
        wc.lpszClassName = kClass;
        wc.hIcon = AppIcon(FALSE);
        wc.hIconSm = AppIcon(TRUE);
        RegisterClassExW(&wc);
        reg = true;
    }
    PState st;
    st.cur.name = u.name;
    st.cur.fullName = u.fullName;
    st.cur.comment = u.comment;
    st.cur.flags = u.flags;
    st.cur.groups = u.groups;
    st.cur.hidden = HiddenOf(QueryHideValue(u.name));
    st.sid = u.sid;
    st.taken = otherUsers;
    st.adminGroup = AdminGroupName();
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
    HWND wnd = CreateWindowExW(WS_EX_DLGMODALFRAME, kClass, Fmt(S_PRP_TITLE, u.name.c_str()).c_str(),
                               WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | WS_MINIMIZEBOX,
                               orc.left + 40, orc.top + 24, 580, 700, owner, nullptr, hi, &st);
    if (!wnd) return false;
    ShowWindow(wnd, SW_SHOW);
    UpdateWindow(wnd);
    SetFocus(st.edName);
    EnableWindow(owner, FALSE);
    MSG m;
    while (!st.done && GetMessageW(&m, nullptr, 0, 0) > 0) {
        if (m.message == WM_PROPS_QUIT) break;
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
