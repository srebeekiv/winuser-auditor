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

// Все локальные группы машины (для списка членства)
bool LoadLocalGroups(std::vector<std::wstring>& out, DWORD& err);

// Текст системной/сетевой ошибки: сначала netmsg.dll (NERR_*), потом FORMAT_MESSAGE_FROM_SYSTEM
std::wstring NetErrText(DWORD code);
