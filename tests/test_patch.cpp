// Тесты планирования изменений учётной записи (make test, без Win32)
#include "../src/patch.h"
#include <cstdio>
#include <string>

static int fails = 0;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL line %d: %s\n", __LINE__, #c); ++fails; } } while (0)

static std::wstring W(const wchar_t* s) { return std::wstring(s); }

static Current MakeCurrent() {
    Current c;
    c.name = W(L"Ivan");
    c.fullName = W(L"Ivan Petrov");
    c.comment = W(L"work");
    c.flags = 0;
    c.groups.push_back(W(L"Users"));
    c.groups.push_back(W(L"Power Users"));
    return c;
}

int main() {
    // ---- имена ----
    wchar_t bad = 0;
    CHECK(CheckAccountName(W(L"Ivan"), &bad) == NAME_OK);
    CHECK(CheckAccountName(W(L"Ivan-Petrov_2"), &bad) == NAME_OK);
    CHECK(CheckAccountName(W(L""), &bad) == NAME_EMPTY);
    CHECK(CheckAccountName(W(L"ABCDEFGHIJKLMNOPQRSTU"), &bad) == NAME_TOO_LONG);   // 21 символ
    CHECK(CheckAccountName(W(L"abcdefghijklmnopqrst"), &bad) == NAME_OK);         // ровно 20
    CHECK(CheckAccountName(W(L"Ivan."), &bad) == NAME_TRAILING_DOT);
    CHECK(CheckAccountName(W(L" Ivan"), &bad) == NAME_SPACE_EDGE);
    CHECK(CheckAccountName(W(L"Ivan "), &bad) == NAME_SPACE_EDGE);
    const wchar_t* forbidden = L"\"/\\[]:|+=;,*?";
    for (const wchar_t* p = forbidden; *p; ++p) {
        std::wstring n = W(L"Iv") + *p + W(L"an");
        bad = 0;
        CHECK(CheckAccountName(n, &bad) == NAME_BAD_CHAR);
        CHECK(bad == *p);
    }
    std::vector<std::wstring> taken = { W(L"Administrator"), W(L"guests") };
    CHECK(NameTaken(W(L"ADMINISTRATOR"), taken));
    CHECK(!NameTaken(W(L"Ivan"), taken));

    // ---- флаги ----
    Desired d;
    d.name = W(L"Ivan");
    d.fullName = W(L"Ivan Petrov");
    d.comment = W(L"work");
    d.groups.push_back(W(L"Users"));
    d.groups.push_back(W(L"Power Users"));
    Current c = MakeCurrent();
    CHECK(BuildPatch(c, d).empty());                       // ничего не поменяли — пустой план
    CHECK(MergeFlags(0, d) == 0);
    d.disable = true;
    CHECK((MergeFlags(0, d) & UF_ACCOUNTDISABLE_) != 0);
    CHECK((MergeFlags(UF_ACCOUNTDISABLE_, Desired()) & UF_ACCOUNTDISABLE_) == 0);
    d.disable = false;
    d.neverExpires = true;
    CHECK((MergeFlags(0, d) & UF_DONT_EXPIRE_PASSWD_) != 0);
    d.neverExpires = false;
    // снятие блокировки трогает только UF_LOCKOUT, отключённая учётка остаётся отключённой
    Desired unl;
    unl.unlock = true;
    unl.disable = true;                       // чекбоксы описывают состояние, а не «переключить»
    unsigned long f2 = MergeFlags(UF_ACCOUNTDISABLE_ | UF_LOCKOUT_, unl);
    CHECK((f2 & UF_LOCKOUT_) == 0);
    CHECK((f2 & UF_ACCOUNTDISABLE_) != 0);
    // чекбокс «отключена» — это именно состояние, а не переключатель
    CHECK((MergeFlags(UF_ACCOUNTDISABLE_, d) & UF_ACCOUNTDISABLE_) == 0);

    // ---- план: состав и порядок ----
    Current locked = MakeCurrent();
    locked.flags = UF_LOCKOUT_;
    d.unlock = true;
    Patch p = BuildPatch(locked, d);                       // только снятие блокировки
    CHECK(p.size() == 1 && p[0].op == OP_FLAGS);
    CHECK(p[0].flagsOld == UF_LOCKOUT_ && (p[0].flags & UF_LOCKOUT_) == 0);

    d.unlock = false;
    d.name = W(L"Ivan2");
    d.comment = W(L"home");
    d.wantPassword = true;
    d.pwd1 = W(L"SuperSecret1");
    d.pwd2 = W(L"SuperSecret2");                           // не совпадают — операции пароля нет
    p = BuildPatch(c, d);
    size_t nRename = 0, nComment = 0, nPwd = 0;
    for (size_t i = 0; i < p.size(); ++i) {
        if (p[i].op == OP_RENAME) ++nRename;
        if (p[i].op == OP_COMMENT) ++nComment;
        if (p[i].op == OP_PASSWORD) ++nPwd;
    }
    CHECK(nRename == 1 && nComment == 1 && nPwd == 0);
    CHECK(p.back().op == OP_RENAME);                      // переименование — последнее
    d.pwd2 = d.pwd1;
    p = BuildPatch(c, d);
    bool hasPwd = false;
    for (size_t i = 0; i < p.size(); ++i)
        if (p[i].op == OP_PASSWORD) { hasPwd = true; CHECK(p[i].value == d.pwd1); }
    CHECK(hasPwd);
    CHECK(p.back().op == OP_RENAME);

    // ---- группы ----
    Current c2 = MakeCurrent();
    Desired d2;
    d2.name = c2.name; d2.fullName = c2.fullName; d2.comment = c2.comment;
    d2.groups.push_back(W(L"Users"));                     // Power Users убрали, Backup Operators добавили
    d2.groups.push_back(W(L"Backup Operators"));
    p = BuildPatch(c2, d2);
    int add = 0, del = 0;
    for (size_t i = 0; i < p.size(); ++i) {
        if (p[i].op == OP_GROUP_ADD) { ++add; CHECK(p[i].group == W(L"Backup Operators")); }
        if (p[i].op == OP_GROUP_DEL) { ++del; CHECK(p[i].group == W(L"Power Users")); }
    }
    CHECK(add == 1 && del == 1);
    CHECK(p.size() == 2);

    // ---- FlagDiff ----
    std::vector<std::wstring> f = FlagDiff(0, UF_ACCOUNTDISABLE_);
    CHECK(f.size() == 1 && f[0] == W(L"disable"));
    f = FlagDiff(UF_ACCOUNTDISABLE_, 0);
    CHECK(f.size() == 1 && f[0] == W(L"enable"));
    f = FlagDiff(UF_LOCKOUT_ | UF_DONT_EXPIRE_PASSWD_, UF_LOCKOUT_);
    CHECK(f.size() == 1 && f[0] == W(L"expires"));
    f = FlagDiff(UF_LOCKOUT_, 0);
    CHECK(f.size() == 1 && f[0] == W(L"unlock"));
    CHECK(FlagDiff(UF_ACCOUNTDISABLE_, UF_ACCOUNTDISABLE_).empty());

    // ---- удаление ----
    CHECK(DeleteBlocked(1001, false) == DEL_OK);
    CHECK(DeleteBlocked(500, false) == DEL_BUILT_IN);      // встроенный администратор
    CHECK(DeleteBlocked(501, true) == DEL_SELF);           // своя учётка
    CHECK(DeleteBlocked(1001, true) == DEL_SELF);

    // ---- рискованное ----
    Current adm = MakeCurrent();
    adm.groups.push_back(W(L"Administrators"));
    Desired dd;
    dd.name = adm.name; dd.fullName = adm.fullName; dd.comment = adm.comment;
    dd.groups.push_back(W(L"Users"));                     // без Administrators
    Patch rp = BuildPatch(adm, dd);
    CHECK(PatchRisky(rp, adm, W(L"Administrators")));
    CHECK(PatchRisky(rp, adm, W(L"administrators")));     // регистр не важен
    CHECK(!PatchRisky(rp, adm, W(L"")));                  // имя группы неизвестно — не пугаем зря
    CHECK(!PatchRisky(rp, adm, W(L"Администраторы")));    // сравнение по имени: UI берёт его из SID
    dd.groups.push_back(W(L"Administrators"));
    Current off = adm;
    off.flags = 0;
    Desired dis;
    dis.name = off.name; dis.fullName = off.fullName; dis.comment = off.comment;
    dis.groups = off.groups;
    dis.disable = true;
    CHECK(PatchRisky(BuildPatch(off, dis), off, W(L"Administrators")));  // отключение админа
    // ---- скрытие на экране входа (Winlogon\\SpecialAccounts\\UserList) ----
    CHECK(HiddenOf(HV_ZERO));
    CHECK(!HiddenOf(HV_ONE));
    CHECK(!HiddenOf(HV_NONE));
    CHECK(!HiddenOf(HV_OTHER));
    CHECK(HideOp(false, false) == -1);
    CHECK(HideOp(true, true) == -1);
    CHECK(HideOp(false, true) == OP_HIDE_SET);
    CHECK(HideOp(true, false) == OP_HIDE_DEL);

    Current hc = MakeCurrent();
    Desired hd;
    hd.name = hc.name; hd.fullName = hc.fullName; hd.comment = hc.comment; hd.groups = hc.groups;
    CHECK(BuildPatch(hc, hd).empty());                     // состояние не меняли — пусто
    hd.hidden = true;
    Patch hp = BuildPatch(hc, hd);
    CHECK(hp.size() == 1 && hp[0].op == OP_HIDE_SET);
    hc.hidden = true; hd.hidden = false;
    hp = BuildPatch(hc, hd);
    CHECK(hp.size() == 1 && hp[0].op == OP_HIDE_DEL);

    // переименование скрываемой учётки: отметку ставим по старому имени, перенос — после Rename
    hc.hidden = false; hd.hidden = true; hd.name = W(L"Ivanov");
    hp = BuildPatch(hc, hd);
    int iRename = -1, iSet = -1, iMove = -1;
    for (size_t i = 0; i < hp.size(); ++i) {
        if (hp[i].op == OP_RENAME) iRename = (int)i;
        if (hp[i].op == OP_HIDE_SET) iSet = (int)i;
        if (hp[i].op == OP_HIDE_MOVE) iMove = (int)i;
    }
    CHECK(iSet >= 0 && iRename > iSet);
    CHECK(iMove == (int)hp.size() - 1);
    CHECK(hp[iMove].value == W(L"Ivanov"));
    // переименование видимой учётки — переноса нет
    hd.hidden = false;
    hp = BuildPatch(hc, hd);
    bool anyMove = false;
    for (size_t i = 0; i < hp.size(); ++i) if (hp[i].op == OP_HIDE_MOVE) anyMove = true;
    CHECK(!anyMove);
    CHECK(hp.back().op == OP_RENAME);

    if (!fails) std::printf("OK\n");
    return fails ? 1 : 0;
}
