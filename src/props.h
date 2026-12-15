// Модальное окно «Свойства учётной записи»: имя, полное имя, описание, состояние,
// пароль, членство в локальных группах. Изменения показываются списком и подтверждаются.
#pragma once
#include <windows.h>
#include <string>
#include <vector>
#include "users.h"

// otherUsers — имена остальных учётных записей (для проверки занятости нового имени).
// true — если что-то реально изменилось: главный список нужно обновить.
bool OpenUserProps(HWND owner, const UserInfo& u, const std::vector<std::wstring>& otherUsers);
