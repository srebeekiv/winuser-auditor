// Дата создания локальной учётной записи. Два источника (Windows Vista … Windows 11, x86/x64):
//  1) событие 4720 журнала Security — точная дата, если включён аудит «Управление учётными записями»;
//  2) время создания папки профиля — резерв: профиль появляется при первом входе, а не при создании учётки.
#pragma once
#include <windows.h>
#include <map>
#include <string>
#include <vector>

enum CreatedSrc { CS_NONE = 0, CS_EVENT = 1, CS_PROFILE = 2 };

// SID и домен учётной записи локальной машины. Пустые строки при неудаче (гость без прав и т.п.)
bool AccountSid(const std::wstring& user, std::wstring& sid, std::wstring& domain);

// Каталог профиля по SID из HKLM\...\ProfileList\<SID>\ProfileImagePath, пусто = профиля нет
std::wstring ProfilePath(const std::wstring& sid);

// Время создания каталога профиля — резервный источник даты создания учётки, 0 = недоступно
ULONGLONG ProfileCreated(const std::wstring& sid);

// Ключ сопоставления события 4720 с конкретной учёткой
struct AccountKey {
    std::wstring sid;
    std::wstring name;   // как в NetUserEnum, регистр не важен
};

struct CreatedFromLog {
    std::map<std::wstring, ULONGLONG> bySid;   // SID → FILETIME (UTC)
    std::map<std::wstring, ULONGLONG> byName;  // имя в нижнем регистре → FILETIME (только локальные домены)
    DWORD error = 0;       // код Win32, 0 = успех
    bool partial = false;  // остановились по лимиту времени или числа событий
    unsigned scanned = 0;  // просмотрено событий 4720

    // Приоритет у совпадения по SID: оно выживает после переименования учётки
    ULONGLONG Lookup(const std::wstring& sid, const std::wstring& name) const;
};

// Обход журнала Security за событиями 4720, новые первыми. wants — какие учётки ищем;
// обход прекращается, когда найдены все, либо по отмене/лимиту.
void LoadCreatedFromLog(const std::vector<AccountKey>& wants, volatile LONG* cancel, CreatedFromLog& out);
