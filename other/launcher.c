// launcher.c
// Универсальный лаунчер: запуск встроенных Windows-программ с принудительным
// языком интерфейса, без смены системного языка пользователя.
//
// Компилируется ДВАЖДЫ: как launcher32.exe (i686-w64-mingw32-gcc) и
// launcher64.exe (x86_64-w64-mingw32-gcc). Обе версии лежат в одной папке
// вместе с lang_hook32.dll и lang_hook64.dll.
//
// Логика:
//   1. Определяем битность целевого .exe по PE-заголовку.
//   2. Если битность целевого файла НЕ совпадает с битностью текущего
//      лаунчера — перезапускаем себя через "напарника" (launcher32/64.exe)
//      той же директории и передаём ему те же аргументы. Это единственный
//      надёжный способ инъекции между разными битностями на Windows —
//      32-битный процесс не может внедриться в 64-битный никак, а обратное
//      требует сложных WOW64-трюков, поэтому проще делегировать напарнику
//      правильной битности.
//   3. Если битность совпадает — создаём целевой процесс в CREATE_SUSPENDED,
//      инжектируем в него lang_hookXX.dll той же битности, DLL выставляет
//      нужный язык через SetProcessPreferredUILanguages, затем резюмируем.
//
// Использование:
//   launcher32.exe "C:\Windows\System32\notepad.exe" de-DE
//   launcher64.exe "C:\Windows\System32\notepad.exe" de-DE
//   (можно просто всегда вызывать launcher64.exe — при 32-битной цели он
//    сам найдёт и вызовет launcher32.exe рядом с собой)

#include <windows.h>
#include <appmodel.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <wchar.h>

#if defined(_WIN64)
    #define SELF_IS_64BIT 1
    #define SIBLING_NAME  L"launcher32.exe"
    #define HOOK_DLL_NAME L"lang_hook64.dll"
#else
    #define SELF_IS_64BIT 0
    #define SIBLING_NAME  L"launcher64.exe"
    #define HOOK_DLL_NAME L"lang_hook32.dll"
#endif

static void GetSelfDir(wchar_t* outDir, DWORD maxLen)
{
    GetModuleFileNameW(NULL, outDir, maxLen);
    wchar_t* lastSlash = wcsrchr(outDir, L'\\');
    if (lastSlash) *(lastSlash + 1) = L'\0';
}

// Возвращает: 32 или 64 при успехе; -1 если файл вообще не PE-образ
// (например .msc/.cpl/.bat — это не бинарники, а документы/скрипты для
// хост-программы); 0 если это валидный PE, но архитектура не x86/x64
// (например ARM64).
static int GetExeBitness(const wchar_t* exePath)
{
    HANDLE hFile = CreateFileW(exePath, GENERIC_READ, FILE_SHARE_READ, NULL,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return -1;

    IMAGE_DOS_HEADER dosHeader;
    DWORD bytesRead;
    if (!ReadFile(hFile, &dosHeader, sizeof(dosHeader), &bytesRead, NULL) ||
        bytesRead != sizeof(dosHeader) || dosHeader.e_magic != IMAGE_DOS_SIGNATURE) {
        CloseHandle(hFile);
        return -1;
    }

    SetFilePointer(hFile, dosHeader.e_lfanew, NULL, FILE_BEGIN);

    DWORD peSignature;
    IMAGE_FILE_HEADER fileHeader;
    if (!ReadFile(hFile, &peSignature, sizeof(peSignature), &bytesRead, NULL) ||
        peSignature != IMAGE_NT_SIGNATURE) {
        CloseHandle(hFile);
        return -1;
    }
    if (!ReadFile(hFile, &fileHeader, sizeof(fileHeader), &bytesRead, NULL)) {
        CloseHandle(hFile);
        return -1;
    }

    CloseHandle(hFile);

    switch (fileHeader.Machine) {
        case IMAGE_FILE_MACHINE_I386:  return 32;
        case IMAGE_FILE_MACHINE_AMD64: return 64;
        default: return 0; // ARM/ARM64 и т.п. — не поддерживаем в этом скелете
    }
}

// Проверяет, оканчивается ли path на ext (регистронезависимо)
static BOOL ExtIs(const wchar_t* path, const wchar_t* ext)
{
    size_t plen = wcslen(path), elen = wcslen(ext);
    if (plen < elen) return FALSE;
    return _wcsicmp(path + plen - elen, ext) == 0;
}

// Эвристика: похоже ли s на языковой тег BCP-47 (de-DE, en-US, uk-UA,
// zh-Hans-CN и т.п.), а не на имя программы/путь. Критерии: только буквы/цифры
// и 1-2 дефиса, ни точек, ни слэшей, ни двоеточий (что отсекает пути и файлы
// с расширениями), разумная длина, начинается с буквы.
static BOOL IsLangTag(const wchar_t* s)
{
    size_t len = wcslen(s);
    if (len < 2 || len > 15) return FALSE;
    if (!iswalpha(s[0])) return FALSE;

    int hyphens = 0;
    for (size_t i = 0; i < len; i++) {
        wchar_t c = s[i];
        if (c == L'-') { hyphens++; continue; }
        if (c == L'.' || c == L'\\' || c == L'/' || c == L':') return FALSE;
        if (!iswalnum(c)) return FALSE;
    }
    return (hyphens >= 1 && hyphens <= 2);
}

// Таблица известных "не-PE" расширений и их хост-программ. Возвращает TRUE,
// если для данного файла нужен хост, и заполняет имя хоста + префикс
// аргументов, которые нужно вставить между хостом и путём к целевому файлу.
static BOOL GetHostForTarget(const wchar_t* path,
                               wchar_t* hostNameOut, DWORD hostNameLen,
                               wchar_t* argsPrefixOut, DWORD argsPrefixLen)
{
    if (ExtIs(path, L".msc")) {
        wcscpy_s(hostNameOut, hostNameLen, L"mmc.exe");
        wcscpy_s(argsPrefixOut, argsPrefixLen, L"");
        return TRUE;
    }
    if (ExtIs(path, L".cpl")) {
        wcscpy_s(hostNameOut, hostNameLen, L"control.exe");
        wcscpy_s(argsPrefixOut, argsPrefixLen, L"");
        return TRUE;
    }
    if (ExtIs(path, L".ps1")) {
        wcscpy_s(hostNameOut, hostNameLen, L"powershell.exe");
        wcscpy_s(argsPrefixOut, argsPrefixLen, L"-NoLogo -ExecutionPolicy Bypass -File ");
        return TRUE;
    }
    if (ExtIs(path, L".bat") || ExtIs(path, L".cmd")) {
        wcscpy_s(hostNameOut, hostNameLen, L"cmd.exe");
        wcscpy_s(argsPrefixOut, argsPrefixLen, L"/c ");
        return TRUE;
    }
    if (ExtIs(path, L".vbs") || ExtIs(path, L".js")) {
        wcscpy_s(hostNameOut, hostNameLen, L"wscript.exe");
        wcscpy_s(argsPrefixOut, argsPrefixLen, L"");
        return TRUE;
    }
    return FALSE;
}

// Возвращает путь к System32 (или SysWOW64 — WOW64-редирекция файловой
// системы делает это автоматически для 32-битного процесса, так что путь
// всегда соответствует битности ТЕКУЩЕГО лаунчера, что и требуется).
static void GetSystem32Dir(wchar_t* outDir, DWORD maxLen)
{
    GetSystemDirectoryW(outDir, maxLen);
}

// Извлекает директорию из полного пути к файлу (обрезает имя файла)
static void GetDirOf(const wchar_t* filePath, wchar_t* outDir, DWORD maxLen)
{
    wcscpy_s(outDir, maxLen, filePath);
    wchar_t* lastSlash = wcsrchr(outDir, L'\\');
    if (lastSlash) *(lastSlash + 1) = L'\0';
}

// Извлекает только имя файла (без директории) из полного пути
static const wchar_t* GetFileNameOf(const wchar_t* filePath)
{
    const wchar_t* lastSlash = wcsrchr(filePath, L'\\');
    return lastSlash ? (lastSlash + 1) : filePath;
}

// Проверяет наличие языковых ресурсов для конкретного файла (peToInject) и
// конкретного языка. Ищет два признака:
//   1) папка <dir>\<langTag>\ вообще существует (языковой пакет поставлен
//      хоть для чего-то в этой директории);
//   2) файл <dir>\<langTag>\<basename>.mui существует (перевод есть именно
//      для ЭТОГО конкретного бинарника).
// Печатает предупреждение, если ресурсов нет — но НЕ блокирует запуск,
// так как Windows всё равно откатится на текущий язык пользователя вместо
// ошибки. Для en-US проверка пропускается — этот язык почти всегда
// доступен через встроенный neutral-resource fallback внутри самого
// бинарника, даже без отдельной языковой папки.
static void CheckLangAvailability(const wchar_t* peToInject, const wchar_t* langTag)
{
    // Раньше здесь был пропуск проверки для en-US ("почти всегда работает
    // через встроенный fallback") — это предположение справедливо для
    // MUI-редакций Windows (Vista+ с полноценной поддержкой языковых
    // пакетов), но НЕ для старых полностью локализованных SKU без MUI
    // вообще (например Windows Server 2008, установленный как "чисто
    // венгерская" версия) — там английских ресурсов может не быть вообще
    // нигде, ни отдельным пакетом, ни встроенным fallback'ом. Проверяем
    // для любого языка одинаково честно.

    wchar_t dir[MAX_PATH];
    GetDirOf(peToInject, dir, MAX_PATH);
    const wchar_t* fileName = GetFileNameOf(peToInject);

    wchar_t langFolder[MAX_PATH];
    swprintf(langFolder, MAX_PATH, L"%ls%ls", dir, langTag);
    BOOL folderExists = (GetFileAttributesW(langFolder) != INVALID_FILE_ATTRIBUTES) &&
                         (GetFileAttributesW(langFolder) & FILE_ATTRIBUTE_DIRECTORY);

    wchar_t muiFile[MAX_PATH];
    swprintf(muiFile, MAX_PATH, L"%ls%ls\\%ls.mui", dir, langTag, fileName);
    BOOL muiExists = (GetFileAttributesW(muiFile) != INVALID_FILE_ATTRIBUTES);

    if (!folderExists && !muiExists) {
        if (_wcsicmp(langTag, L"en-US") == 0) {
            fwprintf(stderr, L"[WARN] No en-US language resources found next to %ls "
                     L"(checked: %ls)\n"
                     L"       This usually still works via a built-in fallback on "
                     L"modern MUI-capable Windows (Vista/7/8/10/11) — but on older "
                     L"or fully-localized single-language editions (e.g. some "
                     L"Windows Server 2008 installs) there may be no English "
                     L"resources on disk at all, and it will fall back to your "
                     L"current display language instead.\n",
                     fileName, langFolder);
        } else {
            fwprintf(stderr, L"[WARN] No language resources found for '%ls' next to %ls\n"
                     L"       (checked: %ls)\n"
                     L"       Windows will likely fall back to your current display "
                     L"language instead.\n"
                     L"       Run this launcher with /list-langs to see which "
                     L"languages are actually installed.\n",
                     langTag, fileName, langFolder);
        }
    } else if (folderExists && !muiExists) {
        fwprintf(stderr, L"[WARN] Language pack folder for '%ls' exists, but no "
                 L"translation found specifically for %ls\n"
                 L"       (checked: %ls)\n"
                 L"       This file may fall back to English or your current "
                 L"language for its strings.\n",
                 langTag, fileName, muiFile);
    } else {
        wprintf(L"[INFO] Language resources for '%ls' found for %ls — should apply correctly.\n",
                langTag, fileName);
    }
}

// Перечисляет поддиректории заданного каталога, чьи имена похожи на
// языковые теги (см. IsLangTag) и содержат хотя бы один файл — это и есть
// практический признак "здесь реально лежат MUI-ресурсы для этого языка".
static void ListLangsIn(const wchar_t* baseDir, const wchar_t* label)
{
    wprintf(L"\n%ls (%ls):\n", label, baseDir);

    wchar_t searchPattern[MAX_PATH];
    swprintf(searchPattern, MAX_PATH, L"%ls\\*", baseDir);

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(searchPattern, &fd);
    if (hFind == INVALID_HANDLE_VALUE) {
        wprintf(L"  (could not read directory)\n");
        return;
    }

    int count = 0;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        if (!IsLangTag(fd.cFileName)) continue;

        // Проверяем, что внутри есть хотя бы один файл (не пустая папка)
        wchar_t innerPattern[MAX_PATH];
        swprintf(innerPattern, MAX_PATH, L"%ls\\%ls\\*.*", baseDir, fd.cFileName);
        WIN32_FIND_DATAW innerFd;
        HANDLE hInner = FindFirstFileW(innerPattern, &innerFd);
        BOOL hasFiles = FALSE;
        if (hInner != INVALID_HANDLE_VALUE) {
            do {
                if (!(innerFd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                    hasFiles = TRUE;
                    break;
                }
            } while (FindNextFileW(hInner, &innerFd));
            FindClose(hInner);
        }

        if (hasFiles) {
            wprintf(L"  %ls\n", fd.cFileName);
            count++;
        }
    } while (FindNextFileW(hFind, &fd));

    FindClose(hFind);

    if (count == 0) {
        wprintf(L"  (none found)\n");
    }
}

// Точная проверка: для конкретного файла (например mmc.exe) показывает,
// для каких из установленных языков реально есть перевод (.mui), а для
// каких — только "общая" папка языка есть, но этого файла в ней нет.
// Это гораздо точнее, чем общий /list-langs, который лишь проверяет, что
// в языковой папке хоть что-то есть — компоненты покрываются языковыми
// пакетами неравномерно (например Notepad может быть переведён, а
// административные оснастки вроде mmc.exe — нет, даже в одном и том же
// установленном языковом пакете).
static void ListLangsForFile(const wchar_t* targetArg)
{
    wchar_t resolvedPath[MAX_PATH];
    DWORD searchLen = SearchPathW(NULL, targetArg, L".exe", MAX_PATH, resolvedPath, NULL);
    if (searchLen == 0 || searchLen > MAX_PATH) {
        fwprintf(stderr, L"[ERROR] Target file not found: %ls\n", targetArg);
        return;
    }

    wchar_t hostName[64] = {0};
    wchar_t argsPrefix[128] = {0};
    wchar_t peToInject[MAX_PATH];

    if (GetHostForTarget(resolvedPath, hostName, 64, argsPrefix, 128)) {
        wchar_t hostResolved[MAX_PATH];
        DWORD hostSearchLen = SearchPathW(NULL, hostName, L".exe", MAX_PATH, hostResolved, NULL);
        if (hostSearchLen == 0 || hostSearchLen > MAX_PATH) {
            fwprintf(stderr, L"[ERROR] Host program not found: %ls\n", hostName);
            return;
        }
        wcscpy_s(peToInject, MAX_PATH, hostResolved);
        wprintf(L"[INFO] %ls is opened via host %ls\n", resolvedPath, hostResolved);
    } else {
        wcscpy_s(peToInject, MAX_PATH, resolvedPath);
    }

    wchar_t dir[MAX_PATH];
    GetDirOf(peToInject, dir, MAX_PATH);
    const wchar_t* fileName = GetFileNameOf(peToInject);

    wprintf(L"\nLanguage coverage for %ls:\n\n", fileName);

    wchar_t globPattern[MAX_PATH];
    swprintf(globPattern, MAX_PATH, L"%ls*", dir); // dir уже оканчивается на '\'

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(globPattern, &fd);
    if (hFind == INVALID_HANDLE_VALUE) {
        wprintf(L"  (could not scan directory)\n");
        return;
    }

    int foundCount = 0, missingCount = 0;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        if (!IsLangTag(fd.cFileName)) continue;

        wchar_t muiPath[MAX_PATH];
        swprintf(muiPath, MAX_PATH, L"%ls%ls\\%ls.mui", dir, fd.cFileName, fileName);
        BOOL exists = (GetFileAttributesW(muiPath) != INVALID_FILE_ATTRIBUTES);
        wprintf(L"  %-16ls %ls\n", fd.cFileName, exists ? L"FOUND" : L"missing");
        if (exists) foundCount++; else missingCount++;
    } while (FindNextFileW(hFind, &fd));

    FindClose(hFind);

    wprintf(L"\n%d language(s) have a translation for %ls, %d do not.\n",
            foundCount, fileName, missingCount);
    wprintf(L"Note: en-US may still work for the missing ones via built-in "
            L"fallback resources embedded in the file itself.\n");
}

static void ListInstalledLanguages(void)
{
    wchar_t system32[MAX_PATH];
    GetSystem32Dir(system32, MAX_PATH);

    wchar_t windir[MAX_PATH];
    GetWindowsDirectoryW(windir, MAX_PATH);

    wprintf(L"Scanning for installed language resource folders...\n");
    wprintf(L"(This finds language subfolders containing at least one file — a "
            L"practical sign that MUI resources for that language are present. "
            L"It is not a complete list of Windows Language Packs, just what's "
            L"visible on disk in these two locations.)\n");

    ListLangsIn(system32, L"System32");
    ListLangsIn(windir, L"Windows directory");

    wprintf(L"\nNote: en-US usually works even if not listed above, thanks to "
            L"built-in fallback resources embedded directly in most system "
            L"binaries.\n");
}

// Путь к объединённому конфиг-файлу: <имя_этого_exe>.cfg (например
// launcher64.cfg). Раньше язык передавался через отдельный lang_hook.cfg —
// теперь это одна и та же логическая единица "текущий язык для запуска",
// просто записанная в файл, названный по имени самого лаунчера, чтобы
// бинарник и его конфиг было легко найти и перенести вместе.
static void GetConfigPath(wchar_t* outPath, DWORD maxLen)
{
    wchar_t exePath[MAX_PATH];
    GetModuleFileNameW(NULL, exePath, MAX_PATH);

    wchar_t* lastSlash = wcsrchr(exePath, L'\\');
    wchar_t* fileName = lastSlash ? (lastSlash + 1) : exePath;

    wchar_t baseName[MAX_PATH];
    wcscpy_s(baseName, MAX_PATH, fileName);
    wchar_t* dot = wcsrchr(baseName, L'.');
    if (dot) *dot = L'\0';

    wchar_t dir[MAX_PATH];
    wcscpy_s(dir, MAX_PATH, exePath);
    wchar_t* dirSlash = wcsrchr(dir, L'\\');
    if (dirSlash) *(dirSlash + 1) = L'\0';

    swprintf(outPath, maxLen, L"%ls%ls.cfg", dir, baseName);
}

// Записывает строку CURRENT_LANG|<язык> в объединённый конфиг-файл.
// CLI-версия шаблонов не хранит (это фича GUI), поэтому просто
// перезаписывает файл целиком одной строкой.
static BOOL WriteLangConfig(const wchar_t* langTag)
{
    wchar_t cfgPath[MAX_PATH];
    GetConfigPath(cfgPath, MAX_PATH);

    FILE* f = _wfopen(cfgPath, L"wb");
    if (!f) return FALSE;

    unsigned short bom = 0xFEFF;
    fwrite(&bom, sizeof(bom), 1, f);

    wchar_t line[128];
    swprintf(line, 128, L"CURRENT_LANG|%ls\r\n", langTag);
    fwrite(line, sizeof(wchar_t), wcslen(line), f);

    fclose(f);
    return TRUE;
}

// Двухэтапная инъекция:
//   1) CreateRemoteThread + LoadLibraryW — загружает DLL в целевой процесс
//      (как и раньше).
//   2) Находим РЕАЛЬНЫЙ базовый адрес загруженной DLL в целевом процессе
//      через CreateToolhelp32Snapshot (а не через усечённый до 32 бит
//      GetExitCodeThread — на 64-битных процессах это давало неверный адрес,
//      если DLL грузилась выше границы 4GB, что на практике почти всегда).
//   3) Загружаем ту же DLL локально (в своём процессе) только чтобы
//      вычислить смещение (RVA) экспортированной функции ApplyLangFromConfig
//      относительно начала модуля — это смещение одинаково в любом процессе,
//      поскольку это один и тот же файл.
//   4) Вызываем ApplyLangFromConfig В ЦЕЛЕВОМ процессе через второй
//      CreateRemoteThread, передавая ей точный путь к конфиг-файлу —
//      DLL ничего не угадывает по имени, путь передаётся явно.
static BOOL InjectAndApplyLang(HANDLE hProcess, DWORD targetPid,
                                 const wchar_t* dllPath, const wchar_t* cfgPath)
{
    // --- Этап 1: LoadLibraryW ---
    SIZE_T dllPathSize = (wcslen(dllPath) + 1) * sizeof(wchar_t);
    LPVOID remoteDllPath = VirtualAllocEx(hProcess, NULL, dllPathSize,
                                            MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remoteDllPath) return FALSE;

    if (!WriteProcessMemory(hProcess, remoteDllPath, dllPath, dllPathSize, NULL)) {
        VirtualFreeEx(hProcess, remoteDllPath, 0, MEM_RELEASE);
        return FALSE;
    }

    HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
    LPTHREAD_START_ROUTINE loadLibraryAddr =
        (LPTHREAD_START_ROUTINE)GetProcAddress(hKernel32, "LoadLibraryW");

    HANDLE hThread1 = CreateRemoteThread(hProcess, NULL, 0, loadLibraryAddr, remoteDllPath, 0, NULL);
    if (!hThread1) {
        VirtualFreeEx(hProcess, remoteDllPath, 0, MEM_RELEASE);
        return FALSE;
    }
    WaitForSingleObject(hThread1, INFINITE);
    CloseHandle(hThread1);
    VirtualFreeEx(hProcess, remoteDllPath, 0, MEM_RELEASE);

    // --- Этап 2: находим реальный базовый адрес DLL в целевом процессе ---
    const wchar_t* dllFileName = wcsrchr(dllPath, L'\\');
    dllFileName = dllFileName ? (dllFileName + 1) : dllPath;

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, targetPid);
    if (hSnap == INVALID_HANDLE_VALUE) return FALSE;

    MODULEENTRY32W me = { sizeof(me) };
    BYTE* remoteModuleBase = NULL;
    if (Module32FirstW(hSnap, &me)) {
        do {
            if (_wcsicmp(me.szModule, dllFileName) == 0) {
                remoteModuleBase = me.modBaseAddr;
                break;
            }
        } while (Module32NextW(hSnap, &me));
    }
    CloseHandle(hSnap);

    if (!remoteModuleBase) return FALSE; // DLL не нашлась в списке модулей — LoadLibraryW не сработал

    // --- Этап 3: вычисляем RVA экспортированной функции локально ---
    HMODULE hLocal = LoadLibraryExW(dllPath, NULL, DONT_RESOLVE_DLL_REFERENCES);
    if (!hLocal) return FALSE;

    FARPROC localFunc = GetProcAddress(hLocal, "ApplyLangFromConfig");
    if (!localFunc) {
        FreeLibrary(hLocal);
        return FALSE;
    }

    ptrdiff_t rva = (BYTE*)localFunc - (BYTE*)hLocal;
    FreeLibrary(hLocal);

    LPTHREAD_START_ROUTINE remoteFunc = (LPTHREAD_START_ROUTINE)(remoteModuleBase + rva);

    // --- Этап 4: вызываем ApplyLangFromConfig(cfgPath) в целевом процессе ---
    SIZE_T cfgPathSize = (wcslen(cfgPath) + 1) * sizeof(wchar_t);
    LPVOID remoteCfgPath = VirtualAllocEx(hProcess, NULL, cfgPathSize,
                                            MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remoteCfgPath) return FALSE;

    if (!WriteProcessMemory(hProcess, remoteCfgPath, cfgPath, cfgPathSize, NULL)) {
        VirtualFreeEx(hProcess, remoteCfgPath, 0, MEM_RELEASE);
        return FALSE;
    }

    HANDLE hThread2 = CreateRemoteThread(hProcess, NULL, 0, remoteFunc, remoteCfgPath, 0, NULL);
    if (!hThread2) {
        VirtualFreeEx(hProcess, remoteCfgPath, 0, MEM_RELEASE);
        return FALSE;
    }
    WaitForSingleObject(hThread2, INFINITE);

    DWORD exitCode = 1;
    GetExitCodeThread(hThread2, &exitCode);

    CloseHandle(hThread2);
    VirtualFreeEx(hProcess, remoteCfgPath, 0, MEM_RELEASE);

    return exitCode == 0; // ApplyLangFromConfig возвращает 0 при успехе
}

static int RelaunchViaSibling(const wchar_t* selfDir, int argc, wchar_t* argv[])
{
    wchar_t siblingPath[MAX_PATH];
    wcscpy_s(siblingPath, MAX_PATH, selfDir);
    wcscat_s(siblingPath, MAX_PATH, SIBLING_NAME);

    if (GetFileAttributesW(siblingPath) == INVALID_FILE_ATTRIBUTES) {
        fwprintf(stderr, L"[ERROR] Sibling launcher not found: %ls\n"
                 L"Both launcher32.exe and launcher64.exe must be in the same folder.\n",
                 siblingPath);
        return 1;
    }

    // Пробрасываем ВСЕ исходные аргументы (argv[1..argc-1]) без изменений —
    // напарник разберёт их точно так же, как это сделали бы мы сами.
    wchar_t cmdLine[4096];
    swprintf(cmdLine, 4096, L"\"%ls\"", siblingPath);
    for (int i = 1; i < argc; i++) {
        wcscat_s(cmdLine, 4096, L" \"");
        wcscat_s(cmdLine, 4096, argv[i]);
        wcscat_s(cmdLine, 4096, L"\"");
    }

    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi;

    if (!CreateProcessW(siblingPath, cmdLine, NULL, NULL, FALSE, 0,
                         NULL, NULL, &si, &pi)) {
        fwprintf(stderr, L"[ERROR] Failed to launch sibling: %lu\n", GetLastError());
        return 1;
    }

    WaitForSingleObject(pi.hProcess, 3000); // не блокируем надолго — целевая
                                              // программа продолжает работать
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}

// Добавляет в cmdLine (с учётом лимита maxLen) все аргументы argv[start..argc-1],
// каждый в кавычках через пробел — это аргументы, которые нужно передать
// напрямую целевой программе (например, notepad.exe "file.txt").
static void AppendPassThroughArgs(wchar_t* cmdLine, DWORD maxLen,
                                    int argc, wchar_t* argv[], int start)
{
    for (int i = start; i < argc; i++) {
        // Кавычки добавляем ТОЛЬКО если внутри аргумента есть пробел —
        // иначе некоторые программы (например control.exe с ключевыми
        // словами вроде "admintools", "system" и т.п.) не распознают
        // аргумент как специальное значение и откатываются на поведение
        // по умолчанию, если он "лишний раз" обёрнут в кавычки.
        BOOL needsQuotes = (wcschr(argv[i], L' ') != NULL);
        wcscat_s(cmdLine, maxLen, L" ");
        if (needsQuotes) wcscat_s(cmdLine, maxLen, L"\"");
        wcscat_s(cmdLine, maxLen, argv[i]);
        if (needsQuotes) wcscat_s(cmdLine, maxLen, L"\"");
    }
}

// explorer.exe — процесс-синглтон на сессию: обычный повторный запуск не
// создаёт новый процесс, а просто передаёт команду уже работающему, поэтому
// инъекция в него "снаружи" не срабатывает. Чтобы это больше не требовало
// отдельного restart_explorer_lang.bat, лаунчер сам завершает explorer.exe
// ТОЛЬКО текущей сессии (не трогая другие залогиненные учётные записи на
// той же машине) перед тем, как запустить новый с нужным языком.
// Сохраняет ТЕКУЩЕЕ значение (или факт его отсутствия) одного значения
// реестра — нужно, чтобы потом можно было восстановить состояние ТОЧНО
// как было, включая случай "значения не существовало вовсе" (тогда при
// восстановлении удаляем, а не пишем пустоту).
typedef struct {
    BOOL existed;
    BYTE data[512];
    DWORD dataSize;
    DWORD type;
} RegValueBackup;

static void BackupRegValue(HKEY root, const wchar_t* subKey, const wchar_t* valueName,
                             RegValueBackup* backup)
{
    backup->existed = FALSE;
    HKEY hKey;
    if (RegOpenKeyExW(root, subKey, 0, KEY_QUERY_VALUE, &hKey) != ERROR_SUCCESS) return;

    backup->dataSize = sizeof(backup->data);
    LONG r = RegQueryValueExW(hKey, valueName, NULL, &backup->type, backup->data, &backup->dataSize);
    backup->existed = (r == ERROR_SUCCESS);
    RegCloseKey(hKey);
}

static void RestoreRegValue(HKEY root, const wchar_t* subKey, const wchar_t* valueName,
                              const RegValueBackup* backup)
{
    HKEY hKey;
    if (RegOpenKeyExW(root, subKey, 0, KEY_SET_VALUE, &hKey) != ERROR_SUCCESS) return;

    if (backup->existed) {
        RegSetValueExW(hKey, valueName, 0, backup->type, backup->data, backup->dataSize);
    } else {
        RegDeleteValueW(hKey, valueName);
    }
    RegCloseKey(hKey);
}

// ЭКСПЕРИМЕНТАЛЬНО. explorer.exe (shell), похоже, определяет язык не только
// (и не столько) через SetProcessPreferredUILanguages, сколько читает его
// из реестра текущего пользователя — именно эти ключи меняет Панель
// управления при переключении языка интерфейса:
//   HKCU\Control Panel\Desktop                 -> PreferredUILanguages
//   HKCU\Control Panel\Desktop\MuiCached        -> MachinePreferredUILanguages
// В отличие от per-process API, это НЕ временное изменение конкретного
// процесса — это меняет настройку уровня учётной записи пользователя и
// переживёт даже перезаход в систему, пока не будет изменено обратно.
// Именно поэтому это отдельная, явно опциональная функция (флаг
// /persist-shell-lang), а не поведение по умолчанию.
static BOOL SetShellPreferredLanguageRegistry(const wchar_t* lang)
{
    wchar_t multiSz[68] = {0};
    wcscpy_s(multiSz, 64, lang);
    DWORD sizeBytes = (DWORD)((wcslen(lang) + 2) * sizeof(wchar_t)); // строка + два '\0'

    BOOL ok1 = FALSE, ok2 = FALSE;

    HKEY hKey;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Control Panel\\Desktop", 0, NULL,
                         0, KEY_SET_VALUE, NULL, &hKey, NULL) == ERROR_SUCCESS) {
        ok1 = (RegSetValueExW(hKey, L"PreferredUILanguages", 0, REG_MULTI_SZ,
                               (const BYTE*)multiSz, sizeBytes) == ERROR_SUCCESS);
        RegCloseKey(hKey);
    }

    HKEY hKey2;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Control Panel\\Desktop\\MuiCached", 0, NULL,
                         0, KEY_SET_VALUE, NULL, &hKey2, NULL) == ERROR_SUCCESS) {
        ok2 = (RegSetValueExW(hKey2, L"MachinePreferredUILanguages", 0, REG_MULTI_SZ,
                               (const BYTE*)multiSz, sizeBytes) == ERROR_SUCCESS);
        RegCloseKey(hKey2);
    }

    return ok1 && ok2;
}

static void KillExplorerInCurrentSessionOnly(void)
{
    DWORD mySession = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &mySession);

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return;

    PROCESSENTRY32W pe = { sizeof(pe) };
    if (Process32FirstW(hSnap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"explorer.exe") == 0) {
                DWORD sess = 0;
                if (ProcessIdToSessionId(pe.th32ProcessID, &sess) && sess == mySession) {
                    HANDLE hProc = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
                    if (hProc) {
                        wprintf(L"[INFO] Terminating existing explorer.exe (PID %lu, "
                                L"current session only)...\n", pe.th32ProcessID);
                        TerminateProcess(hProc, 0);
                        CloseHandle(hProc);
                    }
                }
            }
        } while (Process32NextW(hSnap, &pe));
    }
    CloseHandle(hSnap);
    Sleep(500); // дать системе время освободить desktop-синглтон
}

int wmain(int argc, wchar_t* argv[])
{
    if (argc >= 2 && _wcsicmp(argv[1], L"/list-langs") == 0) {
        if (argc >= 3) {
            ListLangsForFile(argv[2]);
        } else {
            ListInstalledLanguages();
        }
        return 0;
    }

    if (argc < 2) {
        wprintf(L"Usage: %ls [lang-tag] [/user:DOMAIN\\Name /pass:secret] <target> [target args...]\n", argv[0]);
        wprintf(L"       %ls /list-langs\n", argv[0]);
        wprintf(L"       %ls /list-langs <target>\n", argv[0]);
        wprintf(L"Examples:\n");
        wprintf(L"  %ls notepad.exe\n", argv[0]);
        wprintf(L"  %ls de-DE notepad.exe \"C:\\path\\to\\text file.txt\"\n", argv[0]);
        wprintf(L"  %ls de-DE /user:.\\LocalAdmin /pass:secret notepad.exe\n", argv[0]);
        wprintf(L"  %ls /list-langs\n", argv[0]);
        wprintf(L"  %ls /list-langs compmgmt.msc\n", argv[0]);
        wprintf(L"  %ls en-US /persist-shell-lang explorer.exe  (see README section 12)\n", argv[0]);
        wprintf(L"  %ls en-US /temp-shell-lang explorer.exe     (see README section 12)\n", argv[0]);
        wprintf(L"If lang-tag is omitted, defaults to en-US.\n");
        return 1;
    }

    // ---- Разбор аргументов ----
    // Порядок гибкий: [lang-tag] и [/user:... /pass:...] могут идти в любом
    // порядке ДО цели; всё начиная с первого "не флага и не lang-tag"
    // аргумента считается целью и её собственными аргументами.
    const wchar_t* langTag = NULL;
    const wchar_t* username = NULL;
    const wchar_t* password = NULL;
    BOOL persistShellLang = FALSE;
    BOOL tempShellLang = FALSE;
    int targetIdx = -1;

    for (int i = 1; i < argc; i++) {
        const wchar_t* a = argv[i];
        if (_wcsnicmp(a, L"/user:", 6) == 0) { username = a + 6; continue; }
        if (_wcsnicmp(a, L"/pass:", 6) == 0) { password = a + 6; continue; }
        if (_wcsicmp(a, L"/persist-shell-lang") == 0) { persistShellLang = TRUE; continue; }
        if (_wcsicmp(a, L"/temp-shell-lang") == 0) { tempShellLang = TRUE; continue; }
        if (langTag == NULL && IsLangTag(a)) { langTag = a; continue; }
        targetIdx = i;
        break;
    }

    if (targetIdx == -1) {
        fwprintf(stderr, L"[ERROR] No target program specified.\n");
        return 1;
    }

    if (langTag == NULL) {
        langTag = L"en-US";
        wprintf(L"[INFO] No language specified, defaulting to en-US.\n");
    }

    if ((username != NULL) != (password != NULL)) {
        fwprintf(stderr, L"[ERROR] /user: and /pass: must be used together.\n");
        return 1;
    }

    // SYSTEM — не обычная учётная запись: у неё нет пароля и нельзя
    // "залогиниться" под ней через CreateProcessWithLogonW. Для запуска
    // от SYSTEM нужен другой механизм (служба LocalSystem, планировщик
    // заданий с principal SYSTEM, или PsExec -s) — сообщаем явно, а не
    // тихо падаем на непонятной ошибке логона.
    if (username != NULL &&
        (_wcsicmp(username, L"SYSTEM") == 0 ||
         _wcsicmp(username, L"NT AUTHORITY\\SYSTEM") == 0)) {
        fwprintf(stderr, L"[ERROR] Cannot log on as SYSTEM with a password — "
                 L"this account has no logon credentials.\n"
                 L"To run as SYSTEM, launch this tool itself from a SYSTEM-context "
                 L"process instead (a scheduled task with principal SYSTEM, a "
                 L"LocalSystem service, or a tool like PsExec -s).\n");
        return 1;
    }

    const wchar_t* targetArg = argv[targetIdx];
    int passThroughStart = targetIdx + 1;

    // Разрешаем targetArg в полный путь по стандартному порядку поиска Windows:
    // 1) каталог, откуда запущен сам лаунчер
    // 2) текущий рабочий каталог
    // 3) System32
    // 4) каталог Windows
    // 5) все директории из переменной PATH
    wchar_t resolvedPath[MAX_PATH];
    DWORD searchLen = SearchPathW(NULL, targetArg, L".exe", MAX_PATH, resolvedPath, NULL);

    if (searchLen == 0 || searchLen > MAX_PATH) {
        fwprintf(stderr, L"[ERROR] Target file not found (checked current dir, "
                 L"System32, Windows dir, and PATH): %ls\n", targetArg);
        return 1;
    }

    wprintf(L"[INFO] Resolved target path: %ls\n", resolvedPath);

    wchar_t selfDir[MAX_PATH];
    GetSelfDir(selfDir, MAX_PATH);

    // Определяем, что именно нужно инжектировать и запускать:
    //   - если resolvedPath — сам по себе валидный PE (.exe) — работаем с ним напрямую;
    //   - если это "документ" известного типа (.msc/.cpl/.ps1/.bat/.cmd/.vbs/.js) —
    //     ищем его PE-хост (mmc.exe, control.exe, powershell.exe, cmd.exe, wscript.exe),
    //     инжектируем язык в хост, а сам resolvedPath передаём хосту как аргумент.
    wchar_t hostName[64] = {0};
    wchar_t argsPrefix[128] = {0};
    BOOL needsHost = GetHostForTarget(resolvedPath, hostName, 64, argsPrefix, 128);

    wchar_t peToInject[MAX_PATH];   // PE-файл, в который реально идёт инъекция
    wchar_t cmdLine[4096];          // финальная командная строка для CreateProcess

    if (needsHost) {
        wchar_t hostResolved[MAX_PATH];
        DWORD hostSearchLen = SearchPathW(NULL, hostName, L".exe", MAX_PATH, hostResolved, NULL);
        if (hostSearchLen == 0 || hostSearchLen > MAX_PATH) {
            fwprintf(stderr, L"[ERROR] Host program not found: %ls\n", hostName);
            return 1;
        }
        wprintf(L"[INFO] %ls requires host %ls\n", resolvedPath, hostResolved);

        wcscpy_s(peToInject, MAX_PATH, hostResolved);
        swprintf(cmdLine, 4096, L"\"%ls\" %ls\"%ls\"", hostResolved, argsPrefix, resolvedPath);
    } else {
        wcscpy_s(peToInject, MAX_PATH, resolvedPath);
        swprintf(cmdLine, 4096, L"\"%ls\"", resolvedPath);
    }

    // Аргументы, переданные пользователем после цели, пробрасываем напрямую
    // целевой программе (например: launcher64.exe notepad.exe "file.txt")
    AppendPassThroughArgs(cmdLine, 4096, argc, argv, passThroughStart);

    int targetBitness = GetExeBitness(peToInject);
    if (targetBitness == -1) {
        fwprintf(stderr, L"[ERROR] Not a recognized Windows executable (PE) file: %ls\n"
                 L"If this is a script/document type, automatic host wrapping currently\n"
                 L"supports: .msc .cpl .ps1 .bat .cmd .vbs .js\n", peToInject);
        return 1;
    }
    if (targetBitness == 0) {
        fwprintf(stderr, L"[ERROR] Unsupported architecture (e.g. ARM64): %ls\n", peToInject);
        return 1;
    }

    int selfBitness = SELF_IS_64BIT ? 64 : 32;

    if (targetBitness != selfBitness) {
        wprintf(L"[INFO] Target is %d-bit, this launcher is %d-bit. "
                L"Delegating to sibling...\n", targetBitness, selfBitness);
        return RelaunchViaSibling(selfDir, argc, argv);
    }

    // Проверяем, реально ли есть на диске ресурсы для запрошенного языка —
    // если нет, Windows молча откатится на текущий язык пользователя, что
    // легко спутать с "инъекция не сработала". Предупреждаем заранее.
    CheckLangAvailability(peToInject, langTag);

    // explorer.exe — особый случай синглтона, см. комментарий у функции.
    RegValueBackup backupPreferred = {0}, backupMuiCached = {0};
    BOOL needsRegistryRestore = FALSE;

    if (_wcsicmp(GetFileNameOf(resolvedPath), L"explorer.exe") == 0) {
        if (persistShellLang && tempShellLang) {
            fwprintf(stderr, L"[WARN] Both /persist-shell-lang and /temp-shell-lang "
                     L"given — using /temp-shell-lang (temporary takes priority).\n");
            persistShellLang = FALSE;
        }

        if (tempShellLang) {
            wprintf(L"[INFO] /temp-shell-lang: backing up current registry language "
                    L"setting, applying %ls, restarting shell, then restoring the "
                    L"original registry value once explorer.exe has started...\n", langTag);
            BackupRegValue(HKEY_CURRENT_USER, L"Control Panel\\Desktop",
                            L"PreferredUILanguages", &backupPreferred);
            BackupRegValue(HKEY_CURRENT_USER, L"Control Panel\\Desktop\\MuiCached",
                            L"MachinePreferredUILanguages", &backupMuiCached);
            if (!SetShellPreferredLanguageRegistry(langTag)) {
                fwprintf(stderr, L"[WARN] Failed to update registry language setting.\n");
            } else {
                needsRegistryRestore = TRUE;
            }
        } else if (persistShellLang) {
            wprintf(L"[INFO] /persist-shell-lang: updating this user's default UI "
                    L"language registry setting to %ls (persists after logoff, "
                    L"until changed again — this is NOT undone automatically)...\n",
                    langTag);
            if (!SetShellPreferredLanguageRegistry(langTag)) {
                fwprintf(stderr, L"[WARN] Failed to update registry language setting.\n");
            }
        }
        wprintf(L"[INFO] explorer.exe is a per-session singleton — restarting "
                L"current session's shell to apply the language.\n");
        KillExplorerInCurrentSessionOnly();
    }

    // Пишем объединённый конфиг с языком — DLL прочитает его после инъекции
    if (!WriteLangConfig(langTag)) {
        fwprintf(stderr, L"[ERROR] Failed to write config file\n");
        return 1;
    }

    wchar_t dllPath[MAX_PATH];
    wcscpy_s(dllPath, MAX_PATH, selfDir);
    wcscat_s(dllPath, MAX_PATH, HOOK_DLL_NAME);

    if (GetFileAttributesW(dllPath) == INVALID_FILE_ATTRIBUTES) {
        fwprintf(stderr, L"[ERROR] Hook DLL not found: %ls\n", dllPath);
        return 1;
    }

    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi;
    BOOL ok;

    if (username != NULL) {
        // Запуск от имени другого пользователя (обычная учётная запись,
        // НЕ SYSTEM — см. проверку выше). Формат username: "Имя" (локальный
        // аккаунт, домен = ".") либо "ДОМЕН\Имя".
        wchar_t domainBuf[256] = L".";
        wchar_t userBuf[256];
        const wchar_t* backslash = wcschr(username, L'\\');
        if (backslash != NULL) {
            size_t domLen = backslash - username;
            wcsncpy_s(domainBuf, 256, username, domLen);
            wcscpy_s(userBuf, 256, backslash + 1);
        } else {
            wcscpy_s(userBuf, 256, username);
        }

        wprintf(L"[INFO] Logging on as %ls\\%ls...\n", domainBuf, userBuf);

        ok = CreateProcessWithLogonW(
            userBuf, domainBuf, password,
            LOGON_WITH_PROFILE,
            NULL, cmdLine,
            CREATE_SUSPENDED,
            NULL, NULL,
            &si, &pi
        );

        if (!ok) {
            DWORD err = GetLastError();
            fwprintf(stderr, L"[ERROR] CreateProcessWithLogonW failed: %lu\n", err);
            if (err == ERROR_LOGON_FAILURE) {
                fwprintf(stderr, L"        Wrong username or password.\n");
            } else if (err == ERROR_ACCESS_DENIED) {
                fwprintf(stderr, L"        Access denied — the calling process may need "
                         L"to run elevated for cross-user launches.\n");
            }
            return 1;
        }
    } else {
        ok = CreateProcessW(
            NULL, cmdLine,
            NULL, NULL, FALSE,
            CREATE_SUSPENDED,
            NULL, NULL,
            &si, &pi
        );

        if (!ok) {
            fwprintf(stderr, L"[ERROR] CreateProcess failed: %lu\n", GetLastError());
            return 1;
        }
    }

    // GetPackageFullName появилась только в Windows 8 / Server 2012 —
    // на более старых системах (Vista, 7, Server 2008/2008 R2) её нет
    // в kernel32.dll вообще. Прямой вызов создаёт статическую зависимость
    // импорта, из-за которой ВЕСЬ exe отказывается запускаться на таких
    // системах с ошибкой "точка входа не найдена" — ещё до входа в main().
    // Поэтому загружаем её динамически и просто пропускаем проверку, если
    // функции нет (значит, MSIX/AppX там в принципе не существует, поэтому
    // сама проверка неактуальна на таких ОС).
    HMODULE hKernel32ForPkg = GetModuleHandleW(L"kernel32.dll");
    typedef LONG (WINAPI *GetPackageFullName_t)(HANDLE, UINT32*, PWSTR);
    GetPackageFullName_t pGetPackageFullName =
        (GetPackageFullName_t)GetProcAddress(hKernel32ForPkg, "GetPackageFullName");

    if (pGetPackageFullName != NULL) {
        wchar_t pkgName[300] = L"";
        UINT32 pkgNameLen = 300;
        LONG pkgResult = pGetPackageFullName(pi.hProcess, &pkgNameLen, pkgName);
        if (pkgResult == ERROR_SUCCESS) {
            fwprintf(stderr, L"[WARN] This process belongs to a packaged app (MSIX/UWP): %ls\n"
                     L"       The visible window is likely rendered by a different app "
                     L"host process that this tool cannot reach. The requested language "
                     L"may not apply, even though the launch itself succeeds.\n", pkgName);
        }
    }

    wchar_t cfgPath[MAX_PATH];
    GetConfigPath(cfgPath, MAX_PATH);

    if (!InjectAndApplyLang(pi.hProcess, pi.dwProcessId, dllPath, cfgPath)) {
        fwprintf(stderr, L"[ERROR] DLL injection or language apply failed: %lu\n", GetLastError());
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 1;
    }

    ResumeThread(pi.hThread);
    wprintf(L"[OK] Launched %ls with preferred language %ls (PID %lu)\n",
            cmdLine, langTag, pi.dwProcessId);

    if (needsRegistryRestore) {
        // Даём explorer.exe время полностью инициализироваться и прочитать
        // (закешировать у себя) язык из реестра, прежде чем возвращать
        // реестр в исходное состояние. Если восстановить слишком рано —
        // explorer может ещё не успеть прочитать новое значение.
        wprintf(L"[INFO] Waiting for explorer.exe to finish starting up before "
                L"restoring the original registry value...\n");
        Sleep(3000);

        RestoreRegValue(HKEY_CURRENT_USER, L"Control Panel\\Desktop",
                         L"PreferredUILanguages", &backupPreferred);
        RestoreRegValue(HKEY_CURRENT_USER, L"Control Panel\\Desktop\\MuiCached",
                         L"MachinePreferredUILanguages", &backupMuiCached);
        wprintf(L"[INFO] Original registry value restored — no persistent system "
                L"change left behind.\n");
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
