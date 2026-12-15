// Автологон (Automatic Logon): HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon,
// значения AutoAdminLogon / DefaultUserName / DefaultDomainName / DefaultPassword.
// Parоль нужен обязательно: без DefaultPassword Winlogon сам сбрасывает AutoAdminLogon в 0,
// и при этом хранит его в реестре открытым текстом — это показываем пользователю.
#pragma once

#include <windows.h>

#include <string>

struct AutoLogonState {
    bool readable = false;
    bool enabled = false;
    std::wstring user, domain;
    bool plainPassword = false;   // DefaultPassword заполнен
    bool lsaSecret = false;       // пароля в реестре нет, но автологон включён — значит секрет в LSA
};

AutoLogonState QueryAutoLogon();

// Одна строка «как сейчас» для диалога и окна событий (текст берётся из lang.h)
std::wstring AutoLogonLine(const std::wstring& user);

// Проверка подлинности без создания сессии и без профиля: LogonUserW(NETWORK), токен сразу
// закрываем. NETWORK падает, если учётке не выдано право «Доступ с этого компьютера к сети»,
// — тогда повторяем попыткой INTERACTIVE и отдаём результат той попытки, которая не про
// «не тот тип входа». err = 0 при успехе, иначе код Win32 (1326 — неверный пароль).
bool VerifyLogon(const std::wstring& user, const std::wstring& domain, const std::wstring& pwd, DWORD& err);

// Включение пишет AutoAdminLogon=1, DefaultUserName, DefaultDomainName, DefaultPassword (текстом).
bool EnableAutoLogon(const std::wstring& user, const std::wstring& domain, const std::wstring& pwd, DWORD& err);

// Выключение: AutoAdminLogon=0 и удаление DefaultPassword — открытый пароль в реестре оставлять нельзя.
bool DisableAutoLogon(DWORD& err);
