#include "patch.h"
#include <algorithm>
#include <cwchar>

static const wchar_t* kBadChars = L"\"/\\[]:|+=;,*?";   // запрещённые символы имён учётных записей

bool BadNameChar(wchar_t c) { return wcschr(kBadChars, c) != nullptr; }
static const size_t kUnlen = 20;

NameErr CheckAccountName(const std::wstring& name, wchar_t* bad) {
    if (name.empty()) return NAME_EMPTY;
    if (name.size() > kUnlen) return NAME_TOO_LONG;
    if (name[0] == L' ' || name[name.size() - 1] == L' ') return NAME_SPACE_EDGE;
    if (name[name.size() - 1] == L'.') return NAME_TRAILING_DOT;
    for (size_t i = 0; i < name.size(); ++i)
        if (BadNameChar(name[i])) { if (bad) *bad = name[i]; return NAME_BAD_CHAR; }
    return NAME_OK;
}

static std::wstring Lower(std::wstring s) {
    for (size_t i = 0; i < s.size(); ++i) {
        wchar_t c = s[i];
        if (c >= L'A' && c <= L'Z') c = wchar_t(c - L'A' + L'a');
        s[i] = c;
    }
    return s;
}

bool HiddenOf(HideVal v) { return v == HV_ZERO; }

int HideOp(bool current, bool want) {
    if (current == want) return -1;
    return want ? OP_HIDE_SET : OP_HIDE_DEL;
}

bool NameTaken(const std::wstring& name, const std::vector<std::wstring>& taken) {
    std::wstring n = Lower(name);
    for (size_t i = 0; i < taken.size(); ++i)
        if (Lower(taken[i]) == n) return true;
    return false;
}

unsigned long MergeFlags(unsigned long current, const Desired& d) {
    unsigned long f = current;
    if (d.disable) f |= UF_ACCOUNTDISABLE_;
    else f &= ~UF_ACCOUNTDISABLE_;
    if (d.neverExpires) f |= UF_DONT_EXPIRE_PASSWD_;
    else f &= ~UF_DONT_EXPIRE_PASSWD_;
    if (d.unlock) f &= ~UF_LOCKOUT_;          // выставить UF_LOCKOUT нельзя, снять — можно
    return f;
}

static bool Has(const std::vector<std::wstring>& v, const std::wstring& s) {
    std::wstring n = Lower(s);
    for (size_t i = 0; i < v.size(); ++i) if (Lower(v[i]) == n) return true;
    return false;
}

Patch BuildPatch(const Current& c, const Desired& d) {
    Patch p;
    if (Lower(d.name) != Lower(c.name)) {
        PatchItem it; it.op = OP_RENAME; it.value = d.name; p.push_back(it);
    }
    if (d.fullName != c.fullName) {
        PatchItem it; it.op = OP_FULLNAME; it.value = d.fullName; p.push_back(it);
    }
    if (d.comment != c.comment) {
        PatchItem it; it.op = OP_COMMENT; it.value = d.comment; p.push_back(it);
    }
    int hide = HideOp(c.hidden, d.hidden);
    unsigned long nf = MergeFlags(c.flags, d);
    if (nf != c.flags) {
        PatchItem it; it.op = OP_FLAGS; it.flags = nf; it.flagsOld = c.flags; p.push_back(it);
    }
    // отметку «скрыта» ставим/снимаем по СТАРОМУ имени — значение реестра ищется по нему
    if (hide >= 0) {
        PatchItem it; it.op = hide; p.push_back(it);
    }
    if (d.wantPassword && !d.pwd1.empty() && d.pwd1 == d.pwd2) {
        PatchItem it; it.op = OP_PASSWORD; it.value = d.pwd1; p.push_back(it);
    }
    for (size_t i = 0; i < d.groups.size(); ++i)
        if (!Has(c.groups, d.groups[i])) {
            PatchItem it; it.op = OP_GROUP_ADD; it.group = d.groups[i]; p.push_back(it);
        }
    for (size_t i = 0; i < c.groups.size(); ++i)
        if (!Has(d.groups, c.groups[i])) {
            PatchItem it; it.op = OP_GROUP_DEL; it.group = c.groups[i]; p.push_back(it);
        }
    // переименование — в конец: до него все вызовы NetUserSetInfo идут по старому имени
    for (size_t i = 0; i < p.size(); ++i) {
        if (p[i].op == OP_RENAME) {
            PatchItem r = p[i];
            p.erase(p.begin() + i);
            p.push_back(r);
            break;
        }
    }
    // если учётка остаётся скрытой, значение UserList должно переехать на новое имя
    if (Lower(d.name) != Lower(c.name) && d.hidden) {
        PatchItem it; it.op = OP_HIDE_MOVE; it.value = d.name; p.push_back(it);
    }
    return p;
}

std::vector<std::wstring> FlagDiff(unsigned long before, unsigned long after) {
    std::vector<std::wstring> v;
    if (!(before & UF_ACCOUNTDISABLE_) && (after & UF_ACCOUNTDISABLE_)) v.push_back(L"disable");
    if ((before & UF_ACCOUNTDISABLE_) && !(after & UF_ACCOUNTDISABLE_)) v.push_back(L"enable");
    if (!(before & UF_DONT_EXPIRE_PASSWD_) && (after & UF_DONT_EXPIRE_PASSWD_)) v.push_back(L"never");
    if ((before & UF_DONT_EXPIRE_PASSWD_) && !(after & UF_DONT_EXPIRE_PASSWD_)) v.push_back(L"expires");
    if ((before & UF_LOCKOUT_) && !(after & UF_LOCKOUT_)) v.push_back(L"unlock");
    return v;
}

DeleteBlock DeleteBlocked(unsigned long rid, bool isSelf) {
    if (rid == 500) return DEL_BUILT_IN;      // встроенный Administrator
    if (isSelf) return DEL_SELF;
    return DEL_OK;
}

bool PatchRisky(const Patch& p, const Current& c, const std::wstring& adminGroup) {
    if (adminGroup.empty()) return false;
    for (size_t i = 0; i < p.size(); ++i) {
        if (p[i].op == OP_GROUP_DEL && Lower(p[i].group) == Lower(adminGroup)) return true;
        if (p[i].op == OP_FLAGS && (p[i].flags & UF_ACCOUNTDISABLE_) && Has(c.groups, adminGroup)) return true;
    }
    return false;
}
