// Настройки в INI-файле рядом с exe (портабельно). Запись «на лету» с задержкой выполняется вызывающим кодом.
#pragma once
#include <windows.h>
#include <string>

int  IniGetInt(const wchar_t* section, const wchar_t* key, int def);
bool RectVisible(const RECT& r);    // прямоугольник пересекается с каким-либо монитором

struct IniBatch {                   // запись всей секции за один раз
    std::wstring data;
    void Add(const wchar_t* key, int value);
    void Commit(const wchar_t* section);
};
