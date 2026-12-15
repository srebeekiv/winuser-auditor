// Загрузка локальных пользователей, их групп и сессий (Win32 API, без внешних зависимостей)
#pragma once
#include <windows.h>
#include <string>
#include <vector>

struct UserInfo {
    std::wstring name;
    std::wstring fullName;
    std::wstring comment;
    std::vector<std::wstring> groups;
    DWORD flags = 0;           // UF_*
    DWORD rid = 0;
    std::wstring sid;          // SID учётки: держим для журнала и профиля
    ULONGLONG createdFt = 0;   // дата создания учётки, FILETIME (UTC), 0 = неизвестна
    int createdSrc = 0;        // CreatedSrc из created.h: 1 = событие 4720, 2 = папка профиля
    ULONGLONG lastLogonFt = 0; // FILETIME (UTC), 0 = никогда
    DWORD passwordAgeSec = 0;
    DWORD numLogons = 0;
    DWORD badPwCount = 0;
};

struct SessionInfo {
    DWORD id = 0;
    std::wstring user;
    std::wstring domain;
    std::wstring station;
    DWORD state = 0;           // WTS_CONNECTSTATE_CLASS
    ULONGLONG logonFt = 0;
    ULONGLONG lastInputFt = 0;
    ULONGLONG nowFt = 0;
};

bool LoadUsers(std::vector<UserInfo>& out, std::wstring& err);
void LoadSessions(std::vector<SessionInfo>& out);

std::wstring FormatFileTime(ULONGLONG ft);      // локальное время "дд.мм.гггг чч:мм:сс"
std::wstring FormatDuration(ULONGLONG secs);    // "5 мин", "2 ч 10 мин", "1 д 3 ч"
std::wstring SessionStateName(DWORD state);
std::wstring AccountStateText(DWORD flags);
