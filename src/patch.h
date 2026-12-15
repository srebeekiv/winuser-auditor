// План изменений учётной записи: проверка имени, сравнение «было/стало», список операций.
// Файл без Win32 — его логика покрыта тестами (make test), применение — в src/apply.cpp.
#pragma once

#include <string>
#include <vector>

// Копии флагов UF_* из lm.h (тот же числовой ряд). apply.cpp сверяет их static_assert'ом.
enum UfFlag {
    UF_PASSWD_NOTREQD_ = 0x00000020,
    UF_PASSWD_CANT_CHANGE_ = 0x00000040,
    UF_ACCOUNTDISABLE_ = 0x00000002,
    UF_LOCKOUT_ = 0x00000010,
    UF_DONT_EXPIRE_PASSWD_ = 0x00010000
};

enum Op {
    OP_RENAME,        // value — новое имя
    OP_FULLNAME,      // value
    OP_COMMENT,       // value
    OP_FLAGS,         // flags — итоговые UF_*
    OP_PASSWORD,      // value — новый пароль
    OP_GROUP_ADD,     // group
    OP_GROUP_DEL,     // group
    OP_HIDE_SET,      // Winlogon\SpecialAccounts\UserList := 0 (не показывать на экране входа)
    OP_HIDE_DEL,      // значение UserList удаляется (учётка снова видна)
    OP_HIDE_MOVE      // value — новое имя: перенести отметку «скрыта» после переименования
};

struct PatchItem {
    int op = OP_RENAME;
    std::wstring value;
    std::wstring group;
    unsigned long flags = 0;      // итоговые UF_* для OP_FLAGS
    unsigned long flagsOld = 0;   // какие были
};

typedef std::vector<PatchItem> Patch;

struct Current {
    std::wstring name, fullName, comment;
    unsigned long flags = 0;
    std::vector<std::wstring> groups;
    bool hidden = false;      // состояние UserList на момент открытия диалога
};

struct Desired {
    std::wstring name;         // как в поле «имя» (может совпадать с текущим)
    std::wstring fullName;
    std::wstring comment;
    bool disable = false;      // чекбокс «учётная запись отключена»
    bool unlock = false;
    bool neverExpires = false;
    bool wantPassword = false; // чекбокс «установить новый пароль»
    std::wstring pwd1, pwd2;
    std::vector<std::wstring> groups;   // отмеченные в списке группы
    bool hidden = false;       // чекбокс «не показывать на экране входа»
};

// Что лежит в HKLM\...\Winlogon\SpecialAccounts\UserList под именем учётки.
// Значение DWORD 0 прячет учётку с экрана входа; единица или отсутствие значения — показывать.
enum HideVal { HV_NONE = 0, HV_ONE, HV_ZERO, HV_OTHER };
bool HiddenOf(HideVal v);
// Что сделать с значением: -1 — ничего, иначе OP_HIDE_SET / OP_HIDE_DEL
int HideOp(bool current, bool want);

enum NameErr { NAME_OK = 0, NAME_EMPTY, NAME_TOO_LONG, NAME_BAD_CHAR, NAME_TRAILING_DOT, NAME_SPACE_EDGE,
               NAME_TAKEN };

// Символ, запрещённый в имени учётной записи (см. remarks NetLocalGroupAddMembers/NetUserAdd).
bool BadNameChar(wchar_t c);

// Правила имени локальной учётки: до UNLEN (20) символов, без " / \ [ ] : | < > + = ; , ? *,
// не с точкой на конце, не с пробелом по краям.
NameErr CheckAccountName(const std::wstring& name, wchar_t* bad);
bool NameTaken(const std::wstring& name, const std::vector<std::wstring>& taken);   // без учёта регистра

// Итоговые UF_* по текущим флагам и желаемым переключателям.
unsigned long MergeFlags(unsigned long current, const Desired& d);

// Список операций в порядке применения. Имя меняется последним: до него все вызовы идут по старому имени.
Patch BuildPatch(const Current& c, const Desired& d);

// Какие биты UF_* изменились — ключи для строк предпросмотра:
// "disable" "enable" "never" "expires" "unlock"
std::vector<std::wstring> FlagDiff(unsigned long before, unsigned long after);

// Встроенный администратор (RID 500) и своя учётка — не удаляем: это верный способ
// остаться без доступа к машине.
enum DeleteBlock { DEL_OK = 0, DEL_BUILT_IN, DEL_SELF };
DeleteBlock DeleteBlocked(unsigned long rid, bool isSelf);

// Отдельно про опасные операции: снятие администратора с последней учётки с правами админа и т.п.
bool PatchRisky(const Patch& p, const Current& c, const std::wstring& adminGroup);
