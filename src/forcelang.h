// Force EN: запуск оснасток Windows (mmc.exe / control.exe) с английским интерфейсом
// без смены языка системы и без правки реестра.
//
// Принцип — как в отдельном lang-лаунчере: процесс создаётся CREATE_SUSPENDED, в него
// грузится крошечная langhook.dll (LoadLibraryW удалённым потоком), затем вторым
// удалённым потоком вызывается её экспорт ApplyLangW, который дёргает
// SetProcessPreferredUILanguages, и только после этого резюмируется основной поток.
// От исходника отличается тем, что DLL не лежит рядом с exe: она вшита в ресурс и
// извлекается во временную папку по требованию — программа остаётся одним файлом.
//
// Два ограничения, о которых функция сообщает вызывающему коду:
//   • внедрение возможно только в процесс той же битности;
//   • нужны языковые ресурсы en-US (%SystemRoot%\System32\en-US\<host>.mui) — на
//     одиночных локализациях (Vista Home Basic, часть встроенных сборок) их нет.
#pragma once

#include <windows.h>

#include <string>

struct ForcedLaunch {
    bool launched = false;   // процесс оснастки создан
    bool applied = false;    // язык заявлен в нём до старта основного потока
    DWORD err = 0;           // код ошибки последней неудавшейся ступени
    const wchar_t* stage = nullptr;  // короткое имя ступени: hook / create / alloc / write / loadlib / export / apply
};

// Есть ли у хоста англоязычные MUI-ресурсы. false + why — почему оснастка, скорее
// всего, откроется на языке системы.
bool EnResourcesReady(const std::wstring& sysDir, const wchar_t* host, std::wstring& why);

// Три независимые причины, по которой английского интерфейса оснастки не будет.
struct LangProbe {
    bool installed = false;   // en-US есть в машинном списке MUI-языков (пакет установлен)
    bool folder = false;      // есть папка <System32>\en-US
    bool mui = false;         // есть <System32>\en-US\<host>.mui
    std::wstring folderPath, muiPath;
};

LangProbe ProbeEn(const std::wstring& sysDir, const wchar_t* host);

// Разрядность PE-файла: 32 / 64 / 0 (не читается). Внедрение возможно только в свой размер.
int PeBitness(const std::wstring& path);

// Куда извлечён хук (пусто — ещё не извлекался); нужно для окна диагностики.
std::wstring HookFilePath();

// Запуск cmdLine (exe уже с кавычками в начале) с языком lang (L"en-US").
// Любая неудача инжекта не мешает запуску: поток всё равно резюмируется,
// applied = false — вызывающий покажет пояснение.
ForcedLaunch RunForcedLang(const std::wstring& exe, const std::wstring& cmdLine,
                           const std::wstring& workDir, const wchar_t* lang);
