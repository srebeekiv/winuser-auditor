// «CMD от имени этого»: окно командной строки от имени выбранной локальной учётной записи.
// Пароль спрашивает сама программа (CreateProcessWithLogonW), его можно запомнить:
// он хранится в winuser-auditor.ini ЗАШИФРОВАННЫМ через DPAPI (CryptProtectData) — расшифровать
// его можно только под той же учётной записью Windows и на той же машине. Хэш для входа не
// годится: Windows принимает пароль, а не хэш. В диалоге есть кнопка удаления сохранённого пароля.
#pragma once
#include <windows.h>

#include <string>

// Есть ли сохранённый пароль для учётной записи (для галочки в меню).
bool RunAsHasSaved(const std::wstring& user);

// Модальный диалог. sysDir — «C:\Windows\System32\» (с завершающим слэшем, настоящий каталог:
// путь уходит службе вторичного входа, а не нашему процессу, перенаправления WOW64 там нет).
// true — CMD запущен.
bool OpenRunAsCmd(HWND owner, const std::wstring& user, const std::wstring& sysDir);
