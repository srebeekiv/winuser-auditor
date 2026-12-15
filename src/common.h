#pragma once
#include <windows.h>
#include "lang.h"
#include "settings.h"
extern HFONT g_font;   // системный шрифт интерфейса (создаётся в main.cpp)
HICON AppIcon(BOOL small);   // иконка из ресурса exe (src/app.ico), не освобождать
