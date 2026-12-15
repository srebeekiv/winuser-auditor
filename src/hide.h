// Скрытие учётной записи с экрана входа. Ключ реестра:
// HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList
// — DWORD по имени учётки.
// 0 — не показывать, 1 или отсутствие значения — показывать. Актуально для служебных
// учётных записей (ssh, smb, backup), чтобы не плодить лишние плитки на экране входа.
#pragma once

#include <windows.h>

#include <string>
#include <vector>

#include "patch.h"

// Что лежит в UserList под этим именем. Читается нативный вид реестра (64-битный на x64),
// при отсутствии — 32-битный: старые утилиты писали именно туда.
HideVal QueryHideValue(const std::wstring& user);

// Обе функции правят ОБА вида реестра, чтобы результат не зависел от разрядности нашей
// программы. err — код последнего отказа; false, если не удалось ни в один вид.
bool SetHideHidden(const std::wstring& user, DWORD& err);
bool ClearHideValue(const std::wstring& user, DWORD& err);

// Все учётные записи со значением 0 (список для колонки и пакетных операций).
std::vector<std::wstring> HiddenAccounts();

// Перенос значения на новое имя после переименования учётки.
bool MoveHideValue(const std::wstring& from, const std::wstring& to, DWORD& err);
