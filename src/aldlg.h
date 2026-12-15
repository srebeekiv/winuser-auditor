// Диалог автологона для выбранной учётной записи: состояние, проверка пароля (LogonUserW),
// включение и выключние настроек Winlogon.
#pragma once
#include <windows.h>

#include <string>

// true — что-то изменили (главному окну стоит обновить список)
bool OpenAutoLogon(HWND owner, const std::wstring& user);
