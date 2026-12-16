// По-английски только для отображения: реальные (локализованные) имена остаются во
// всех вызовах NetApi, поэтому изменения в системе применяются корректно.
#pragma once

#include <windows.h>

#include <string>

// Включён ли режим Force EN (ставит main.cpp при старте и по переключателю).
void SetEnglishNames(bool on);
bool EnglishNamesOn();

// Английское имя встроенной группы/учётки по строке SID ("" — если имя неизвестно
// или режим выключен). Работает без обращения к сети и без LSALookup.
std::wstring EnNameOfSid(const std::wstring& sid);

// То же по имени на машине: имя -> SID (LookupAccountNameW) -> английский вариант.
// Результат кэшируется, в том числе отрицательный: список групп запрашивается часто.
std::wstring EnNameOfAccount(const std::wstring& name);

// Отобразить имя: английский вариант, если режим включён и он известен.
std::wstring DisplayNameOf(const std::wstring& name);

// «Администраторы → Administrators», для списков изменений: видно, что реально меняется.
std::wstring DisplayNamePair(const std::wstring& name);
