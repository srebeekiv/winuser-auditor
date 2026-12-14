#pragma once
#include <windows.h>
#include <string>
#include "users.h"

// Окно пользователя: сведения + история входов/выходов из журнала Security
void OpenUserDetail(HWND owner, const UserInfo& user, const std::wstring& sessionLine);
