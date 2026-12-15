// Применение плана изменений к локальной учётной записи (NetUserSetInfo, NetLocalGroup*Members).
// Все вызовы требуют прав администратора: манифест их запрашивает при старте.
#pragma once
#include <windows.h>
#include <string>
#include <vector>
#include "patch.h"

struct OpError {
    int op = OP_RENAME;
    DWORD code = 0;         // NET_API_STATUS / код Win32
    std::wstring group;     // для операций с группами
};

// false — если хотя бы одна операция не прошла. errs — подробности по каждой неудаче;
// после неудачного переименования остальные операции не выполняются (имя уже не то).
bool ApplyPatch(const std::wstring& account, const std::wstring& sid, const Patch& p, std::vector<OpError>& errs);

struct NewAccount {
    std::wstring name, fullName, comment, password;
    bool neverExpires = false;
    bool hidden = false;      // не показывать на экране входа (UserList := 0)
    std::vector<std::wstring> groups;
};

// Удаление учётной записи. Папку профиля и файлы не трогает — только SAM-запись.
bool DeleteAccount(const std::wstring& name, DWORD& err);

// Создание: NetUserAdd уровня 1 (UF_SCRIPT, при желании UF_DONT_EXPIRE_PASSWD), затем
// полное имя и членство в группах. false — если не создана сама учётка (err — причина);
// post — ошибки уже после создания (имя/группы), учётка при этом осталась.
bool CreateAccount(const NewAccount& na, DWORD& err, std::vector<OpError>& post);

// Имя группы локальных администраторов в текущей локализации (SID S-1-5-32-544)
std::wstring AdminGroupName();
bool UserIsAdmin(const std::vector<std::wstring>& groups);

// Учётная запись, под которой запущен процесс (важно при удалении)
std::wstring CurrentUserName();

// Все локальные группы машины (для списка членства)
bool LoadLocalGroups(std::vector<std::wstring>& out, DWORD& err);

// Текст системной/сетевой ошибки: сначала netmsg.dll (NERR_*), потом FORMAT_MESSAGE_FROM_SYSTEM
std::wstring NetErrText(DWORD code);
