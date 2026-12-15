// Чтение журнала Security (события входа/выхода) и состояние политики аудита
#pragma once
#include <windows.h>
#include <string>
#include <vector>

struct LogEvent {
    ULONGLONG ft = 0;          // время события, FILETIME (UTC)
    int id = 0;                // 4624 / 4625 / 4634 / 4647 / 4720 … 4781
    int logonType = -1;
    std::wstring user, domain, logonId, ip, workstation, process, status, subStatus;
    // события управления учётной записью (4720…4781): кто изменил и что именно
    std::wstring subject, oldName, newName;
    ULONGLONG durationSec = 0; // для входа — до найденного выхода
    bool hasDuration = false;
};

struct LoadResult {
    std::vector<LogEvent> events;   // новые сверху
    DWORD error = 0;                // код ошибки Win32, 0 = успех
    bool truncated = false;
};

// Выполняется в рабочем потоке. Периодически шлёт notify/progressMsg(wParam=serial, lParam=просмотрено)
void QueryUserEvents(const std::wstring& user, volatile LONG* cancel, HWND notify,
                     UINT progressMsg, WPARAM serial, LoadResult& out);

struct AuditState {
    bool ok = false;               // удалось ли прочитать политику
    bool logonSuccess = false, logonFailure = false, logoffSuccess = false;
};
AuditState QueryAuditState();
bool EnableLogonAudit(DWORD& err);
void EnableSecurityPrivilege();
