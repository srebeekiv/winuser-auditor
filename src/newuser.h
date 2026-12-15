// Форма создания локальной учётной записи (своя, не системная оснастка).
#pragma once
#include <windows.h>
#include <string>
#include <vector>

// otherUsers — уже занятые имена (без учёта регистра). true — если учётка создана.
bool OpenNewUser(HWND owner, const std::vector<std::wstring>& otherUsers, std::wstring& created);
