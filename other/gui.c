// gui.c
// Полноценное нативное Win32 GUI-приложение (НЕ обёртка над CLI) для запуска
// встроенных Windows-программ с принудительным языком интерфейса, плюс
// вкладка анализа покрытия языковых пакетов по установленным программам.
//
// Компилируется дважды: как lang_launcher_gui32.exe и lang_launcher_gui64.exe,
// использует ту же inject-логику (CREATE_SUSPENDED + LoadLibrary + DLL,
// вызывающая SetProcessPreferredUILanguages), что и консольный launcher.exe.
// Делит с ним lang_hook32.dll / lang_hook64.dll. Хранит собственный
// объединённый конфиг <имя_exe>.cfg (текущий язык + шаблоны запуска).
//
// Для целей с несовпадающей битностью GUI делегирует запуск консольному
// напарнику launcher32.exe/launcher64.exe (та же техника, что и в CLI-версии,
// без дублирования кросс-битностной инъекции внутри GUI).

#include <windows.h>
#include <appmodel.h>
#include <tlhelp32.h>
#include <commctrl.h>
#include <commdlg.h>
#include <stdio.h>
#include <wchar.h>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "advapi32.lib")

#if defined(_WIN64)
    #define SELF_IS_64BIT 1
    #define HOOK_DLL_NAME    L"lang_hook64.dll"
    #define CLI_SIBLING_NAME L"launcher64.exe"
    #define CLI_OTHER_NAME   L"launcher32.exe"
#else
    #define SELF_IS_64BIT 0
    #define HOOK_DLL_NAME    L"lang_hook32.dll"
    #define CLI_SIBLING_NAME L"launcher32.exe"
    #define CLI_OTHER_NAME   L"launcher64.exe"
#endif

#define APP_VERSION L"0.11"

// ---------- Идентификаторы элементов управления ----------
#define ID_TAB            100

#define ID_LANG_EDIT      110
#define ID_TARGET_EDIT    111
#define ID_BROWSE_BTN     112
#define ID_ARGS_EDIT      113
#define ID_USER_CHK       114
#define ID_PERSIST_SHELL_CHK 125
#define ID_TEMP_SHELL_CHK 126
#define ID_USER_EDIT      115
#define ID_PASS_EDIT      116
#define ID_LAUNCH_BTN     117
#define ID_LOG_EDIT       118
#define ID_CREATE_BAT_BTN 119

#define ID_SCAN_BTN       121
#define ID_COVERAGE_LIST  122
#define ID_SUMMARY_LABEL  123
#define ID_FILTER_EDIT    130

#define ID_TEMPLATE_LIST        140
#define ID_TEMPLATE_NAME_EDIT   141
#define ID_TEMPLATE_SAVE_BTN    142
#define ID_TEMPLATE_DELETE_BTN  143

static HWND g_hMain, g_hTab, g_hPage1, g_hPage2;
static HWND g_hLangEdit, g_hTargetEdit, g_hArgsEdit, g_hUserChk, g_hUserEdit,
            g_hPassEdit, g_hLaunchBtn, g_hLogEdit, g_hPersistShellChk, g_hTempShellChk;
static HWND g_hScanBtn, g_hCoverageList, g_hSummaryLabel, g_hFilterEdit;
static HWND g_hTemplateList, g_hTemplateNameEdit;
static BOOL g_coverageScanned = FALSE; // ленивое сканирование — один раз при первом открытии вкладки
static HINSTANCE g_hInst;

// Кэш результатов последнего полного сканирования — нужен, чтобы фильтр
// по мере ввода мог мгновенно перестраивать список без повторного
// обращения к диску на каждое нажатие клавиши.
#define MAX_COVERAGE_ROWS 800
typedef struct {
    wchar_t program[64];
    int count;
    wchar_t langs[2048];   // ЧИСТЫЙ список тегов через запятую — парсится при двойном клике
    wchar_t note[32];      // необязательная пометка для отображения, напр. "(via mmc.exe)"
} CoverageRow;
static CoverageRow g_coverageRows[MAX_COVERAGE_ROWS];
static int g_coverageRowCount = 0;

// Сохранённые шаблоны запуска (язык + программа + аргументы), персистятся
// в объединённый конфиг-файл <имя_exe>.cfg рядом с exe (см. GetConfigPath).
#define MAX_TEMPLATES 100
typedef struct {
    wchar_t name[64];
    wchar_t lang[64];
    wchar_t target[MAX_PATH];
    wchar_t args[512];
} Template;
static Template g_templates[MAX_TEMPLATES];
static int g_templateCount = 0;

// ================================================================
// ЧАСТЬ 1: Общие вспомогательные функции (те же, что в launcher.c)
// ================================================================

static void GetSelfDir(wchar_t* outDir, DWORD maxLen)
{
    GetModuleFileNameW(NULL, outDir, maxLen);
    wchar_t* lastSlash = wcsrchr(outDir, L'\\');
    if (lastSlash) *(lastSlash + 1) = L'\0';
}

static void GetSystem32Dir(wchar_t* outDir, DWORD maxLen)
{
    GetSystemDirectoryW(outDir, maxLen);
}

static void GetDirOf(const wchar_t* filePath, wchar_t* outDir, DWORD maxLen)
{
    wcscpy_s(outDir, maxLen, filePath);
    wchar_t* lastSlash = wcsrchr(outDir, L'\\');
    if (lastSlash) *(lastSlash + 1) = L'\0';
}

static const wchar_t* GetFileNameOf(const wchar_t* filePath)
{
    const wchar_t* lastSlash = wcsrchr(filePath, L'\\');
    return lastSlash ? (lastSlash + 1) : filePath;
}

// Возврат: 32/64 при успехе, -1 не PE вовсе, 0 неподдерживаемая архитектура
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

    DWORD peSig;
    IMAGE_FILE_HEADER fh;
    if (!ReadFile(hFile, &peSig, sizeof(peSig), &bytesRead, NULL) || peSig != IMAGE_NT_SIGNATURE) {
        CloseHandle(hFile);
        return -1;
    }
    if (!ReadFile(hFile, &fh, sizeof(fh), &bytesRead, NULL)) {
        CloseHandle(hFile);
        return -1;
    }
    CloseHandle(hFile);

    switch (fh.Machine) {
        case IMAGE_FILE_MACHINE_I386:  return 32;
        case IMAGE_FILE_MACHINE_AMD64: return 64;
        default: return 0;
    }
}

static BOOL ExtIs(const wchar_t* path, const wchar_t* ext)
{
    size_t plen = wcslen(path), elen = wcslen(ext);
    if (plen < elen) return FALSE;
    return _wcsicmp(path + plen - elen, ext) == 0;
}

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

// Путь к объединённому конфиг-файлу: <имя_этого_exe>.cfg (например
// lang_launcher_gui64.cfg). Хранит и текущий язык для запуска (строка
// CURRENT_LANG|...), и все сохранённые шаблоны (строки TEMPLATE|...) —
// один файл вместо двух, назван по имени самого exe для удобства переноса.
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

// Двухэтапная инъекция — см. подробный комментарий в launcher.c у
// одноимённой функции. Логика идентична: LoadLibraryW первым потоком,
// поиск реального адреса модуля через Toolhelp32 (не через усечённый до
// 32 бит exit code), затем явный вызов ApplyLangFromConfig вторым потоком
// с точным путём к конфигу.
static BOOL InjectAndApplyLang(HANDLE hProcess, DWORD targetPid,
                                 const wchar_t* dllPath, const wchar_t* cfgPath)
{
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

    if (!remoteModuleBase) return FALSE;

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

    return exitCode == 0;
}

// Добавляет строку в лог-окно (многострочный readonly Edit) и прокручивает вниз
static void Log(const wchar_t* fmt, ...)
{
    wchar_t buf[1024];
    va_list args;
    va_start(args, fmt);
    vswprintf(buf, 1024, fmt, args);
    va_end(args);

    int len = GetWindowTextLengthW(g_hLogEdit);
    SendMessageW(g_hLogEdit, EM_SETSEL, len, len);
    SendMessageW(g_hLogEdit, EM_REPLACESEL, FALSE, (LPARAM)buf);
    SendMessageW(g_hLogEdit, EM_REPLACESEL, FALSE, (LPARAM)L"\r\n");
    SendMessageW(g_hLogEdit, EM_SCROLLCARET, 0, 0);
}

// ================================================================
// ЧАСТЬ 2: Вкладка 1 — Запуск
// ================================================================

// Делегирует запуск консольному напарнику нужной битности (launcher32/64.exe),
// когда битность цели не совпадает с битностью самого GUI. Логика инъекции
// не дублируется — мы просто передаём управление уже готовому бинарнику.
static BOOL DelegateToConsoleSibling(const wchar_t* selfDir, const wchar_t* langTag,
                                       const wchar_t* username, const wchar_t* password,
                                       const wchar_t* targetArg, const wchar_t* argsStr,
                                       int targetBitness)
{
    const wchar_t* siblingName = (targetBitness == 64) ? L"launcher64.exe" : L"launcher32.exe";

    wchar_t siblingPath[MAX_PATH];
    wcscpy_s(siblingPath, MAX_PATH, selfDir);
    wcscat_s(siblingPath, MAX_PATH, siblingName);

    if (GetFileAttributesW(siblingPath) == INVALID_FILE_ATTRIBUTES) {
        Log(L"[ERROR] %ls not found next to the GUI — cannot handle %d-bit targets.",
            siblingName, targetBitness);
        return FALSE;
    }

    wchar_t cmdLine[4096];
    swprintf(cmdLine, 4096, L"\"%ls\" \"%ls\"", siblingPath, langTag);
    if (username && wcslen(username) > 0) {
        wchar_t userFlag[300], passFlag[300];
        swprintf(userFlag, 300, L" /user:%ls", username);
        swprintf(passFlag, 300, L" /pass:%ls", password);
        wcscat_s(cmdLine, 4096, userFlag);
        wcscat_s(cmdLine, 4096, passFlag);
    }
    wcscat_s(cmdLine, 4096, L" \"");
    wcscat_s(cmdLine, 4096, targetArg);
    wcscat_s(cmdLine, 4096, L"\"");
    if (argsStr && wcslen(argsStr) > 0) {
        wcscat_s(cmdLine, 4096, L" ");
        wcscat_s(cmdLine, 4096, argsStr);
    }

    Log(L"[INFO] Target is %d-bit — delegating to %ls", targetBitness, siblingName);

    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi;
    if (!CreateProcessW(siblingPath, cmdLine, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        Log(L"[ERROR] Failed to launch %ls: %lu", siblingName, GetLastError());
        return FALSE;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return TRUE;
}

// explorer.exe — процесс-синглтон на сессию, см. подробный комментарий в
// launcher.c у одноимённой функции. Реализация идентична, просто использует
// Log() вместо wprintf для вывода в лог-окно GUI.
// ЭКСПЕРИМЕНТАЛЬНО. См. подробный комментарий у одноимённой функции в
// launcher.c — explorer.exe (shell), похоже, определяет язык не только
// через SetProcessPreferredUILanguages, но и из реестра пользователя.
// Это меняет настройку УРОВНЯ УЧЁТНОЙ ЗАПИСИ (переживает перезаход в
// систему), поэтому включается только явным чекбоксом, не по умолчанию.
// См. подробный комментарий в launcher.c у одноимённых функций.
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

static BOOL SetShellPreferredLanguageRegistry(const wchar_t* lang)
{
    wchar_t multiSz[68] = {0};
    wcscpy_s(multiSz, 64, lang);
    DWORD sizeBytes = (DWORD)((wcslen(lang) + 2) * sizeof(wchar_t));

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
                        Log(L"[INFO] Terminating existing explorer.exe (PID %lu, "
                            L"current session only)...", pe.th32ProcessID);
                        TerminateProcess(hProc, 0);
                        CloseHandle(hProc);
                    }
                }
            }
        } while (Process32NextW(hSnap, &pe));
    }
    CloseHandle(hSnap);
    Sleep(500);
}

// Forward declaration — реализация ниже, в разделе шаблонов/конфига,
// но нужна уже в DoLaunch (эта функция определена файлом позже).
static void SetCurrentLangAndSave(const wchar_t* langTag);

static void DoLaunch(void)
{
    wchar_t langTag[64], targetArg[MAX_PATH], argsStr[1024];
    wchar_t username[300] = L"", password[300] = L"";

    GetWindowTextW(g_hLangEdit, langTag, 64);
    GetWindowTextW(g_hTargetEdit, targetArg, MAX_PATH);
    GetWindowTextW(g_hArgsEdit, argsStr, 1024);

    if (wcslen(langTag) == 0) {
        wcscpy_s(langTag, 64, L"en-US");
        Log(L"[INFO] No language specified, defaulting to en-US.");
    }
    if (wcslen(targetArg) == 0) {
        Log(L"[ERROR] Target program is empty.");
        return;
    }

    BOOL useCreds = (SendMessageW(g_hUserChk, BM_GETCHECK, 0, 0) == BST_CHECKED);
    if (useCreds) {
        GetWindowTextW(g_hUserEdit, username, 300);
        GetWindowTextW(g_hPassEdit, password, 300);
        if (wcslen(username) == 0 || wcslen(password) == 0) {
            Log(L"[ERROR] Username and password are both required when "
                L"\"Run as different user\" is checked.");
            return;
        }
        if (_wcsicmp(username, L"SYSTEM") == 0 || _wcsicmp(username, L"NT AUTHORITY\\SYSTEM") == 0) {
            Log(L"[ERROR] Cannot log on as SYSTEM with a password — this account has "
                L"no logon credentials. Run this tool itself from a SYSTEM context "
                L"instead (a scheduled task, a LocalSystem service, or PsExec -s).");
            return;
        }
    }

    wchar_t resolvedPath[MAX_PATH];
    DWORD searchLen = SearchPathW(NULL, targetArg, L".exe", MAX_PATH, resolvedPath, NULL);
    if (searchLen == 0 || searchLen > MAX_PATH) {
        Log(L"[ERROR] Target file not found (checked current dir, System32, "
            L"Windows dir, and PATH): %ls", targetArg);
        return;
    }
    Log(L"[INFO] Resolved target path: %ls", resolvedPath);

    wchar_t selfDir[MAX_PATH];
    GetSelfDir(selfDir, MAX_PATH);

    wchar_t hostName[64] = {0}, argsPrefix[128] = {0};
    BOOL needsHost = GetHostForTarget(resolvedPath, hostName, 64, argsPrefix, 128);

    wchar_t peToInject[MAX_PATH];
    wchar_t cmdLine[4096];

    if (needsHost) {
        wchar_t hostResolved[MAX_PATH];
        DWORD hostSearchLen = SearchPathW(NULL, hostName, L".exe", MAX_PATH, hostResolved, NULL);
        if (hostSearchLen == 0 || hostSearchLen > MAX_PATH) {
            Log(L"[ERROR] Host program not found: %ls", hostName);
            return;
        }
        Log(L"[INFO] %ls requires host %ls", resolvedPath, hostResolved);
        wcscpy_s(peToInject, MAX_PATH, hostResolved);
        swprintf(cmdLine, 4096, L"\"%ls\" %ls\"%ls\"", hostResolved, argsPrefix, resolvedPath);
    } else {
        wcscpy_s(peToInject, MAX_PATH, resolvedPath);
        swprintf(cmdLine, 4096, L"\"%ls\"", resolvedPath);
    }

    if (wcslen(argsStr) > 0) {
        wcscat_s(cmdLine, 4096, L" ");
        wcscat_s(cmdLine, 4096, argsStr);
    }

    int targetBitness = GetExeBitness(peToInject);
    if (targetBitness == -1) {
        Log(L"[ERROR] Not a recognized Windows executable (PE) file: %ls", peToInject);
        Log(L"        Supported document types: .msc .cpl .ps1 .bat .cmd .vbs .js");
        return;
    }
    if (targetBitness == 0) {
        Log(L"[ERROR] Unsupported architecture (e.g. ARM64): %ls", peToInject);
        return;
    }

    int selfBitness = SELF_IS_64BIT ? 64 : 32;
    if (targetBitness != selfBitness) {
        DelegateToConsoleSibling(selfDir, langTag, useCreds ? username : NULL,
                                  useCreds ? password : NULL, targetArg, argsStr, targetBitness);
        return;
    }

    // Проверка доступности языковых ресурсов — теперь для ЛЮБОГО языка,
    // включая en-US. Раньше en-US пропускался ("почти всегда работает
    // через встроенный fallback"), но это верно только для MUI-редакций
    // Windows (Vista+ с поддержкой языковых пакетов) — на старых полностью
    // локализованных SKU без MUI (например некоторые установки Windows
    // Server 2008) английских ресурсов может не быть вообще нигде.
    {
        wchar_t dir[MAX_PATH];
        GetDirOf(peToInject, dir, MAX_PATH);
        const wchar_t* fileName = GetFileNameOf(peToInject);

        wchar_t muiFile[MAX_PATH];
        swprintf(muiFile, MAX_PATH, L"%ls%ls\\%ls.mui", dir, langTag, fileName);
        if (GetFileAttributesW(muiFile) == INVALID_FILE_ATTRIBUTES) {
            if (_wcsicmp(langTag, L"en-US") == 0) {
                Log(L"[WARN] No en-US translation found for %ls — this usually still "
                    L"works via built-in fallback on modern Windows, but may not on "
                    L"older or fully-localized single-language editions.", fileName);
            } else {
                Log(L"[WARN] No '%ls' translation found for %ls — Windows will likely "
                    L"fall back to your current display language.", langTag, fileName);
            }
        }
    }

    // explorer.exe — процесс-синглтон на сессию, обычный запуск не создаёт
    // новый процесс. Завершаем существующий explorer.exe ТОЛЬКО текущей
    // сессии перед запуском нового — так это работает прямо из GUI, без
    // отдельного restart_explorer_lang.bat.
    RegValueBackup backupPreferred = {0}, backupMuiCached = {0};
    BOOL needsRegistryRestore = FALSE;

    if (_wcsicmp(GetFileNameOf(resolvedPath), L"explorer.exe") == 0) {
        BOOL persistShellLang = (SendMessageW(g_hPersistShellChk, BM_GETCHECK, 0, 0) == BST_CHECKED);
        BOOL tempShellLang = (SendMessageW(g_hTempShellChk, BM_GETCHECK, 0, 0) == BST_CHECKED);

        if (tempShellLang) {
            Log(L"[INFO] Backing up current registry language setting, applying "
                L"%ls, restarting shell, then restoring the original value once "
                L"explorer.exe has started...", langTag);
            BackupRegValue(HKEY_CURRENT_USER, L"Control Panel\\Desktop",
                            L"PreferredUILanguages", &backupPreferred);
            BackupRegValue(HKEY_CURRENT_USER, L"Control Panel\\Desktop\\MuiCached",
                            L"MachinePreferredUILanguages", &backupMuiCached);
            if (!SetShellPreferredLanguageRegistry(langTag)) {
                Log(L"[WARN] Failed to update registry language setting.");
            } else {
                needsRegistryRestore = TRUE;
            }
        } else if (persistShellLang) {
            Log(L"[INFO] Also updating this user's default UI language registry "
                L"setting to %ls (persists after logoff, until changed again — "
                L"this is NOT undone automatically).", langTag);
            if (!SetShellPreferredLanguageRegistry(langTag)) {
                Log(L"[WARN] Failed to update registry language setting.");
            }
        }

        Log(L"[INFO] explorer.exe is a per-session singleton — restarting "
            L"current session's shell to apply the language.");
        KillExplorerInCurrentSessionOnly();
    }

    wchar_t cfgPath[MAX_PATH];
    GetConfigPath(cfgPath, MAX_PATH);
    SetCurrentLangAndSave(langTag);

    wchar_t dllPath[MAX_PATH];
    wcscpy_s(dllPath, MAX_PATH, selfDir);
    wcscat_s(dllPath, MAX_PATH, HOOK_DLL_NAME);
    if (GetFileAttributesW(dllPath) == INVALID_FILE_ATTRIBUTES) {
        Log(L"[ERROR] Hook DLL not found: %ls", dllPath);
        return;
    }

    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi;
    BOOL ok;

    if (useCreds) {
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

        Log(L"[INFO] Logging on as %ls\\%ls...", domainBuf, userBuf);
        ok = CreateProcessWithLogonW(userBuf, domainBuf, password, LOGON_WITH_PROFILE,
                                      NULL, cmdLine, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
        if (!ok) {
            DWORD err = GetLastError();
            Log(L"[ERROR] CreateProcessWithLogonW failed: %lu", err);
            if (err == ERROR_LOGON_FAILURE) Log(L"        Wrong username or password.");
            return;
        }
    } else {
        ok = CreateProcessW(NULL, cmdLine, NULL, NULL, FALSE, CREATE_SUSPENDED,
                             NULL, NULL, &si, &pi);
        if (!ok) {
            Log(L"[ERROR] CreateProcess failed: %lu", GetLastError());
            return;
        }
    }

    // GetPackageFullName появилась только в Windows 8 / Server 2012 — на
    // более старых системах (Vista, 7, Server 2008/2008 R2) её нет в
    // kernel32.dll вообще. Прямой вызов создаёт статическую зависимость
    // импорта, из-за которой ВЕСЬ exe отказывается запускаться на таких
    // системах ("точка входа не найдена", ещё до создания окна). Поэтому
    // грузим её динамически и просто пропускаем проверку, если функции нет.
    HMODULE hKernel32ForPkg = GetModuleHandleW(L"kernel32.dll");
    typedef LONG (WINAPI *GetPackageFullName_t)(HANDLE, UINT32*, PWSTR);
    GetPackageFullName_t pGetPackageFullName =
        (GetPackageFullName_t)GetProcAddress(hKernel32ForPkg, "GetPackageFullName");

    if (pGetPackageFullName != NULL) {
        wchar_t pkgName[300] = L"";
        UINT32 pkgNameLen = 300;
        LONG pkgResult = pGetPackageFullName(pi.hProcess, &pkgNameLen, pkgName);
        if (pkgResult == ERROR_SUCCESS) {
            Log(L"[WARN] This process belongs to a packaged app (MSIX/UWP): %ls", pkgName);
            Log(L"       The visible window is likely rendered by a different app "
                L"host process that this tool cannot reach. The requested language "
                L"may not apply, even though the launch itself succeeds.");
        }
    }

    if (!InjectAndApplyLang(pi.hProcess, pi.dwProcessId, dllPath, cfgPath)) {
        Log(L"[ERROR] DLL injection or language apply failed: %lu", GetLastError());
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return;
    }

    ResumeThread(pi.hThread);
    Log(L"[OK] Launched %ls with preferred language %ls (PID %lu)",
        GetFileNameOf(peToInject), langTag, pi.dwProcessId);

    if (needsRegistryRestore) {
        Log(L"[INFO] Waiting for explorer.exe to finish starting up before "
            L"restoring the original registry value...");
        Sleep(3000); // блокирует GUI на 3 секунды — сознательный компромисс,
                     // чтобы explorer.exe гарантированно успел прочитать язык
                     // до того, как мы вернём реестр обратно

        RestoreRegValue(HKEY_CURRENT_USER, L"Control Panel\\Desktop",
                         L"PreferredUILanguages", &backupPreferred);
        RestoreRegValue(HKEY_CURRENT_USER, L"Control Panel\\Desktop\\MuiCached",
                         L"MachinePreferredUILanguages", &backupMuiCached);
        Log(L"[INFO] Original registry value restored — no persistent system "
            L"change left behind.");
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

// Создаёт .bat-скрипт, который вызывает консольный launcherXX.exe (той же
// битности, что и сам GUI) с текущими значениями полей Language/Target/
// Arguments — удобно, чтобы потом запускать конкретную программу на нужном
// языке одним двойным щелчком, без открытия GUI вообще.
static void OnCreateBatScript(void)
{
    wchar_t langTag[64], targetArg[MAX_PATH], argsStr[1024];
    GetWindowTextW(g_hLangEdit, langTag, 64);
    GetWindowTextW(g_hTargetEdit, targetArg, MAX_PATH);
    GetWindowTextW(g_hArgsEdit, argsStr, 1024);

    if (wcslen(langTag) == 0) wcscpy_s(langTag, 64, L"en-US");
    if (wcslen(targetArg) == 0) {
        Log(L"[ERROR] Target program is empty — nothing to put in the script.");
        return;
    }

    // Для имени файла по умолчанию берём только имя программы без пути/
    // расширения (targetArg может быть как "notepad.exe", так и полным путём)
    const wchar_t* baseName = wcsrchr(targetArg, L'\\');
    baseName = baseName ? (baseName + 1) : targetArg;
    wchar_t baseNameNoExt[MAX_PATH];
    wcscpy_s(baseNameNoExt, MAX_PATH, baseName);
    wchar_t* dot = wcsrchr(baseNameNoExt, L'.');
    if (dot) *dot = L'\0';

    wchar_t saveBuf[MAX_PATH];
    swprintf(saveBuf, MAX_PATH, L"Launch_%ls_%ls.bat", baseNameNoExt, langTag);

    OPENFILENAMEW ofn = { sizeof(ofn) };
    ofn.hwndOwner = g_hMain;
    ofn.lpstrFilter = L"Batch files\0*.bat\0All files\0*.*\0";
    ofn.lpstrFile = saveBuf;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrDefExt = L"bat";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;

    if (!GetSaveFileNameW(&ofn)) return; // пользователь отменил диалог

    // Содержимое скрипта: вызывает launcherXX.exe рядом с самим собой через
    // %~dp0 — работает независимо от того, куда потом перенесут .bat,
    // ПОКА он лежит в одной папке с launcherXX.exe.
    wchar_t content[4096];
    if (wcslen(argsStr) > 0) {
        swprintf(content, 4096, L"@echo off\r\n\"%%~dp0%ls\" \"%ls\" \"%ls\" %ls\r\n",
                 CLI_SIBLING_NAME, langTag, targetArg, argsStr);
    } else {
        swprintf(content, 4096, L"@echo off\r\n\"%%~dp0%ls\" \"%ls\" \"%ls\"\r\n",
                 CLI_SIBLING_NAME, langTag, targetArg);
    }

    // Пишем в ANSI (текущая кодовая страница), а не UTF-16/UTF-8 — так
    // надёжнее для cmd.exe, особенно на старых сборках Windows, и корректно
    // обрабатывает кириллицу в путях через системную кодовую страницу.
    char ansiContent[8192];
    WideCharToMultiByte(CP_ACP, 0, content, -1, ansiContent, 8192, NULL, NULL);

    FILE* f = _wfopen(saveBuf, L"wb");
    if (!f) {
        Log(L"[ERROR] Failed to create batch script: %ls", saveBuf);
        return;
    }
    fwrite(ansiContent, 1, strlen(ansiContent), f);
    fclose(f);

    Log(L"[OK] Batch script created: %ls", saveBuf);
    Log(L"     Note: keep it in the same folder as %ls, or it won't find it.", CLI_SIBLING_NAME);
}

static void OnBrowse(void)
{
    wchar_t fileBuf[MAX_PATH] = L"";
    OPENFILENAMEW ofn = { sizeof(ofn) };
    ofn.hwndOwner = g_hMain;
    ofn.lpstrFilter = L"Programs and scripts\0*.exe;*.msc;*.cpl;*.bat;*.cmd;*.ps1;*.vbs;*.js\0All files\0*.*\0";
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrInitialDir = L"C:\\Windows\\System32";
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;

    if (GetOpenFileNameW(&ofn)) {
        SetWindowTextW(g_hTargetEdit, fileBuf);
    }
}

// ================================================================
// ЧАСТЬ 3: Вкладка 2 — Покрытие языков
// ================================================================

// Собирает список языков, реально присутствующих в System32 (папка
// существует и содержит хотя бы один файл), в массив строк.
// Возвращает количество найденных языков.
static int CollectInstalledLangs(wchar_t langs[][16], int maxLangs)
{
    int count = 0;

    wchar_t system32[MAX_PATH];
    GetSystem32Dir(system32, MAX_PATH);

    wchar_t pattern[MAX_PATH];
    swprintf(pattern, MAX_PATH, L"%ls\\*", system32);

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(pattern, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return 0;

    do {
        if (count >= maxLangs) break;
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        if (!IsLangTag(fd.cFileName)) continue;

        wchar_t innerPattern[MAX_PATH];
        swprintf(innerPattern, MAX_PATH, L"%ls\\%ls\\*.*", system32, fd.cFileName);
        WIN32_FIND_DATAW innerFd;
        HANDLE hInner = FindFirstFileW(innerPattern, &innerFd);
        BOOL hasFiles = FALSE;
        if (hInner != INVALID_HANDLE_VALUE) {
            do {
                if (!(innerFd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) { hasFiles = TRUE; break; }
            } while (FindNextFileW(hInner, &innerFd));
            FindClose(hInner);
        }

        if (hasFiles) {
            wcscpy_s(langs[count], 16, fd.cFileName);
            count++;
        }
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);

    return count;
}

// Перестраивает видимое содержимое ListView из уже собранного кэша
// g_coverageRows, применяя текстовый фильтр по имени программы (без
// обращения к диску — мгновенно на каждое нажатие клавиши). В lParam
// каждой строки ListView сохраняется индекс в кэше — нужно для двойного
// клика, чтобы точно найти исходную запись даже после фильтрации.
static void RefilterCoverageList(const wchar_t* filter)
{
    SendMessageW(g_hCoverageList, LVM_DELETEALLITEMS, 0, 0);

    BOOL hasFilter = (filter != NULL && wcslen(filter) > 0);
    wchar_t filterLower[128] = L"";
    if (hasFilter) {
        wcscpy_s(filterLower, 128, filter);
        _wcslwr_s(filterLower, 128);
    }

    int row = 0;
    for (int i = 0; i < g_coverageRowCount; i++) {
        if (hasFilter) {
            wchar_t progLower[64];
            wcscpy_s(progLower, 64, g_coverageRows[i].program);
            _wcslwr_s(progLower, 64);
            if (wcsstr(progLower, filterLower) == NULL) continue;
        }

        LVITEMW item = {0};
        item.mask = LVIF_TEXT | LVIF_PARAM;
        item.iItem = row;
        item.iSubItem = 0;
        item.pszText = g_coverageRows[i].program;
        item.lParam = (LPARAM)i;
        SendMessageW(g_hCoverageList, LVM_INSERTITEMW, 0, (LPARAM)&item);

        wchar_t countText[16];
        swprintf(countText, 16, L"%d", g_coverageRows[i].count);
        ListView_SetItemText(g_hCoverageList, row, 1, countText);

        if (g_coverageRows[i].note[0] != L'\0') {
            wchar_t display[2100];
            swprintf(display, 2100, L"%ls %ls", g_coverageRows[i].langs, g_coverageRows[i].note);
            ListView_SetItemText(g_hCoverageList, row, 2, display);
        } else {
            ListView_SetItemText(g_hCoverageList, row, 2, g_coverageRows[i].langs);
        }

        row++;
    }
}

// Полное сканирование: для КАЖДОЙ *.exe верхнего уровня System32 проверяет
// сразу ВСЕ установленные языки и собирает список тех, для которых есть
// перевод (.mui) — в одну строку в таблице. Даёт полную картину "программа
// -> какие языки для неё реально есть" за один проход, без необходимости
// выбирать язык заранее. Результат кэшируется в g_coverageRows — дальше
// фильтр работает по кэшу, без повторного сканирования диска.
// Сканирует все *.exe в одной директории и добавляет их в g_coverageRows.
// Если встречает mmc.exe или control.exe — запоминает их список языков в
// hostLangsOut/hostCountOut, чтобы потом использовать как "прокси"-покрытие
// для .msc/.cpl файлов (у них своих .mui обычно нет — их язык фактически
// определяется языком программы-хоста, которая их открывает).
static void ScanExeDirectory(const wchar_t* dirPath, wchar_t langs[][16], int langCount,
                               wchar_t* mmcLangsOut, int* mmcCountOut,
                               wchar_t* controlLangsOut, int* controlCountOut,
                               int* programsWithAnyLang, int* programsWithNone)
{
    wchar_t pattern[MAX_PATH];
    swprintf(pattern, MAX_PATH, L"%ls\\*.exe", dirPath);

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(pattern, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return;

    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        if (g_coverageRowCount >= MAX_COVERAGE_ROWS) break;

        wchar_t matchList[2048] = L"";
        int matchCount = 0;

        for (int i = 0; i < langCount; i++) {
            wchar_t muiPath[MAX_PATH];
            swprintf(muiPath, MAX_PATH, L"%ls\\%ls\\%ls.mui", dirPath, langs[i], fd.cFileName);
            if (GetFileAttributesW(muiPath) != INVALID_FILE_ATTRIBUTES) {
                if (matchCount > 0) wcscat_s(matchList, 2048, L", ");
                wcscat_s(matchList, 2048, langs[i]);
                matchCount++;
            }
        }

        if (matchCount > 0) (*programsWithAnyLang)++; else (*programsWithNone)++;

        if (_wcsicmp(fd.cFileName, L"mmc.exe") == 0) {
            wcscpy_s(mmcLangsOut, 2048, matchList);
            *mmcCountOut = matchCount;
        } else if (_wcsicmp(fd.cFileName, L"control.exe") == 0) {
            wcscpy_s(controlLangsOut, 2048, matchList);
            *controlCountOut = matchCount;
        }

        CoverageRow* row = &g_coverageRows[g_coverageRowCount];
        wcscpy_s(row->program, 64, fd.cFileName);
        row->count = matchCount;
        wcscpy_s(row->langs, 2048, (matchCount > 0) ? matchList :
                 L"(none — English/current-language fallback only)");
        row->note[0] = L'\0';
        g_coverageRowCount++;
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
}

// Сканирует .msc или .cpl файлы в директории и добавляет их в
// g_coverageRows, используя переданное hostLangs/hostCount как покрытие
// (эти типы файлов сами не имеют .mui — их язык определяется хостом,
// который их открывает: mmc.exe для .msc, control.exe для .cpl).
static void ScanDocumentType(const wchar_t* dirPath, const wchar_t* extension,
                               const wchar_t* hostName, const wchar_t* hostLangs, int hostCount)
{
    wchar_t pattern[MAX_PATH];
    swprintf(pattern, MAX_PATH, L"%ls\\*%ls", dirPath, extension);

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(pattern, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return;

    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        if (g_coverageRowCount >= MAX_COVERAGE_ROWS) break;

        CoverageRow* row = &g_coverageRows[g_coverageRowCount];
        wcscpy_s(row->program, 64, fd.cFileName);
        row->count = hostCount;
        wcscpy_s(row->langs, 2048, (hostCount > 0) ? hostLangs :
                 L"(none — English/current-language fallback only)");
        swprintf(row->note, 32, L"(via %ls)", hostName);
        g_coverageRowCount++;
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
}

static void ScanFullCoverage(void)
{
    SetWindowTextW(g_hSummaryLabel, L"Scanning, please wait...");
    ShowWindow(g_hScanBtn, SW_HIDE);
    HCURSOR oldCursor = SetCursor(LoadCursorW(NULL, IDC_WAIT));

    wchar_t langs[64][16];
    int langCount = CollectInstalledLangs(langs, 64);

    g_coverageRowCount = 0;

    wchar_t system32[MAX_PATH];
    GetSystem32Dir(system32, MAX_PATH);
    wchar_t windir[MAX_PATH];
    GetWindowsDirectoryW(windir, MAX_PATH);

    int programsWithAnyLang = 0, programsWithNone = 0;
    wchar_t mmcLangs[2048] = L"", controlLangs[2048] = L"";
    int mmcCount = 0, controlCount = 0;

    if (langCount > 0) {
        // *.exe: System32 — здесь же попутно ловим mmc.exe/control.exe для
        // последующего использования как покрытие для .msc/.cpl
        ScanExeDirectory(system32, langs, langCount, mmcLangs, &mmcCount,
                          controlLangs, &controlCount, &programsWithAnyLang, &programsWithNone);
        // *.exe: каталог Windows (regedit.exe, explorer.exe и т.п. лежат тут)
        ScanExeDirectory(windir, langs, langCount, mmcLangs, &mmcCount,
                          controlLangs, &controlCount, &programsWithAnyLang, &programsWithNone);

        // .msc и .cpl — своих .mui обычно не имеют, показываем покрытие хоста
        ScanDocumentType(system32, L".msc", L"mmc.exe", mmcLangs, mmcCount);
        ScanDocumentType(system32, L".cpl", L"control.exe", controlLangs, controlCount);
    }

    wchar_t currentFilter[128];
    GetWindowTextW(g_hFilterEdit, currentFilter, 128);
    RefilterCoverageList(currentFilter);

    SetCursor(oldCursor);
    ShowWindow(g_hScanBtn, SW_SHOW);

    wchar_t summary[350];
    swprintf(summary, 350, L"%d languages detected. %d programs have at least "
             L"one translation, %d have none. Scope: top-level *.exe in System32 "
             L"and Windows dir, plus .msc/.cpl (shown via their host program's coverage).",
             langCount, programsWithAnyLang, programsWithNone);
    SetWindowTextW(g_hSummaryLabel, summary);
}

// ================================================================
// ЧАСТЬ 3.5: Шаблоны запуска (сохранение/загрузка настроек)
// ================================================================

// Разбивает строку line (будет модифицирована) по разделителю '|' на 4 поля
static void SplitLine4(wchar_t* line, wchar_t out0[64], wchar_t out1[64],
                         wchar_t out2[MAX_PATH], wchar_t out3[512])
{
    out0[0] = out1[0] = out2[0] = out3[0] = L'\0';
    wchar_t* rest = line;

    wchar_t* sep = wcschr(rest, L'|');
    if (!sep) { wcscpy_s(out0, 64, rest); return; }
    *sep = L'\0'; wcscpy_s(out0, 64, rest); rest = sep + 1;

    sep = wcschr(rest, L'|');
    if (!sep) { wcscpy_s(out1, 64, rest); return; }
    *sep = L'\0'; wcscpy_s(out1, 64, rest); rest = sep + 1;

    sep = wcschr(rest, L'|');
    if (!sep) { wcscpy_s(out2, MAX_PATH, rest); return; }
    *sep = L'\0'; wcscpy_s(out2, MAX_PATH, rest); rest = sep + 1;

    wcscpy_s(out3, 512, rest);
}

// Текущий выбранный язык — хранится в памяти и пишется в конфиг вместе с
// шаблонами при каждом запуске (см. SetCurrentLangAndSave).
static wchar_t g_currentLang[64] = L"en-US";

static void LoadConfig(void)
{
    g_templateCount = 0;

    wchar_t path[MAX_PATH];
    GetConfigPath(path, MAX_PATH);

    FILE* f = _wfopen(path, L"rb");
    if (!f) return; // файла ещё нет — ни языка, ни шаблонов пока не сохраняли

    static wchar_t buf[32768];
    size_t n = fread(buf, sizeof(wchar_t), 32767, f);
    fclose(f);
    buf[n] = L'\0';

    wchar_t* p = buf;
    if (n > 0 && buf[0] == 0xFEFF) p++; // пропускаем BOM

    wchar_t* context = NULL;
    wchar_t* line = wcstok_s(p, L"\n", &context);
    while (line != NULL) {
        size_t len = wcslen(line);
        if (len > 0 && line[len - 1] == L'\r') line[len - 1] = L'\0';

        if (wcsncmp(line, L"CURRENT_LANG|", 13) == 0) {
            wcscpy_s(g_currentLang, 64, line + 13);
        } else if (wcsncmp(line, L"TEMPLATE|", 9) == 0 && g_templateCount < MAX_TEMPLATES) {
            wchar_t rest[2048];
            wcscpy_s(rest, 2048, line + 9);
            SplitLine4(rest, g_templates[g_templateCount].name,
                       g_templates[g_templateCount].lang,
                       g_templates[g_templateCount].target,
                       g_templates[g_templateCount].args);
            g_templateCount++;
        }
        line = wcstok_s(NULL, L"\n", &context);
    }
}

static void SaveConfig(void)
{
    wchar_t path[MAX_PATH];
    GetConfigPath(path, MAX_PATH);

    FILE* f = _wfopen(path, L"wb");
    if (!f) return;

    unsigned short bom = 0xFEFF;
    fwrite(&bom, sizeof(bom), 1, f);

    wchar_t line[2048];
    swprintf(line, 2048, L"CURRENT_LANG|%ls\r\n", g_currentLang);
    fwrite(line, sizeof(wchar_t), wcslen(line), f);

    for (int i = 0; i < g_templateCount; i++) {
        swprintf(line, 2048, L"TEMPLATE|%ls|%ls|%ls|%ls\r\n",
                 g_templates[i].name, g_templates[i].lang,
                 g_templates[i].target, g_templates[i].args);
        fwrite(line, sizeof(wchar_t), wcslen(line), f);
    }
    fclose(f);
}

// Вызывается перед каждым запуском — обновляет CURRENT_LANG в памяти и
// сразу пишет объединённый конфиг на диск (DLL прочитает его после
// инъекции по точному пути, переданному явным параметром).
static void SetCurrentLangAndSave(const wchar_t* langTag)
{
    wcscpy_s(g_currentLang, 64, langTag);
    SaveConfig();
}

static void RefreshTemplateListBox(void)
{
    SendMessageW(g_hTemplateList, LB_RESETCONTENT, 0, 0);
    for (int i = 0; i < g_templateCount; i++) {
        SendMessageW(g_hTemplateList, LB_ADDSTRING, 0, (LPARAM)g_templates[i].name);
    }
}

static void OnSaveTemplate(void)
{
    wchar_t name[64];
    GetWindowTextW(g_hTemplateNameEdit, name, 64);
    if (wcslen(name) == 0) {
        MessageBoxW(g_hMain, L"Enter a name for this template first.",
                    L"Template name required", MB_OK | MB_ICONWARNING);
        return;
    }

    wchar_t lang[64], target[MAX_PATH], args[512];
    GetWindowTextW(g_hLangEdit, lang, 64);
    GetWindowTextW(g_hTargetEdit, target, MAX_PATH);
    GetWindowTextW(g_hArgsEdit, args, 512);

    // Если шаблон с таким именем уже есть — перезаписываем его
    int idx = -1;
    for (int i = 0; i < g_templateCount; i++) {
        if (_wcsicmp(g_templates[i].name, name) == 0) { idx = i; break; }
    }
    if (idx == -1) {
        if (g_templateCount >= MAX_TEMPLATES) {
            MessageBoxW(g_hMain, L"Template limit reached (100).", L"Cannot save", MB_OK | MB_ICONWARNING);
            return;
        }
        idx = g_templateCount++;
    }

    wcscpy_s(g_templates[idx].name, 64, name);
    wcscpy_s(g_templates[idx].lang, 64, lang);
    wcscpy_s(g_templates[idx].target, MAX_PATH, target);
    wcscpy_s(g_templates[idx].args, 512, args);

    SaveConfig();
    RefreshTemplateListBox();
    Log(L"[INFO] Template '%ls' saved.", name);
}

static void OnDeleteTemplate(void)
{
    int idx = (int)SendMessageW(g_hTemplateList, LB_GETCURSEL, 0, 0);
    if (idx == LB_ERR) {
        MessageBoxW(g_hMain, L"Select a template to delete first.",
                    L"No template selected", MB_OK | MB_ICONWARNING);
        return;
    }

    wchar_t deletedName[64];
    wcscpy_s(deletedName, 64, g_templates[idx].name);

    for (int i = idx; i < g_templateCount - 1; i++) {
        g_templates[i] = g_templates[i + 1];
    }
    g_templateCount--;

    SaveConfig();
    RefreshTemplateListBox();
    Log(L"[INFO] Template '%ls' deleted.", deletedName);
}

static void OnLoadTemplate(int idx)
{
    if (idx < 0 || idx >= g_templateCount) return;

    SetWindowTextW(g_hLangEdit, g_templates[idx].lang);
    SetWindowTextW(g_hTargetEdit, g_templates[idx].target);
    SetWindowTextW(g_hArgsEdit, g_templates[idx].args);
    SetWindowTextW(g_hTemplateNameEdit, g_templates[idx].name);

    Log(L"[INFO] Template '%ls' loaded.", g_templates[idx].name);
}

// ================================================================
// ЧАСТЬ 4: Создание окна и элементов управления
// ================================================================

static void CreatePage1Controls(HWND parent)
{
    CreateWindowW(L"STATIC", L"Language tag (e.g. de-DE, empty = en-US) — pick from "
                  L"dropdown or type freely:",
                  WS_CHILD | WS_VISIBLE, 15, 15, 450, 18, parent, NULL, g_hInst, NULL);
    // CBS_DROPDOWN (не DROPDOWNLIST) — позволяет и выбрать из списка, и
    // ввести язык вручную, если его нет в списке доступных для программы.
    // Список заполняется автоматически при двойном клике по программе на
    // вкладке Language Coverage — только языками, реально доступными для неё.
    g_hLangEdit = CreateWindowW(L"COMBOBOX", L"", WS_CHILD | WS_VISIBLE | CBS_DROPDOWN | WS_VSCROLL,
                  15, 35, 150, 150, parent, (HMENU)ID_LANG_EDIT, g_hInst, NULL);

    CreateWindowW(L"STATIC", L"Target program / script (.exe, .msc, .cpl, .bat, .ps1, .vbs):",
                  WS_CHILD | WS_VISIBLE, 15, 70, 400, 18, parent, NULL, g_hInst, NULL);
    g_hTargetEdit = CreateWindowW(L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER,
                  15, 90, 400, 24, parent, (HMENU)ID_TARGET_EDIT, g_hInst, NULL);
    CreateWindowW(L"BUTTON", L"Browse...", WS_CHILD | WS_VISIBLE,
                  425, 89, 90, 26, parent, (HMENU)ID_BROWSE_BTN, g_hInst, NULL);

    CreateWindowW(L"STATIC", L"Arguments for target (typed exactly as on command line):",
                  WS_CHILD | WS_VISIBLE, 15, 125, 400, 18, parent, NULL, g_hInst, NULL);
    g_hArgsEdit = CreateWindowW(L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER,
                  15, 145, 500, 24, parent, (HMENU)ID_ARGS_EDIT, g_hInst, NULL);

    g_hUserChk = CreateWindowW(L"BUTTON", L"Run as different user",
                  WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                  15, 180, 200, 22, parent, (HMENU)ID_USER_CHK, g_hInst, NULL);

    // Два независимых чекбокса для explorer.exe: "temp" — рекомендуемый,
    // самоочищающийся вариант (реестр меняется и сразу возвращается назад
    // после того, как shell успел прочитать язык при старте); "persist" —
    // старый вариант, который оставляет изменение в реестре навсегда.
    // Если оба отмечены — в коде побеждает "temp" (см. DoLaunch).
    g_hTempShellChk = CreateWindowW(L"BUTTON",
                  L"Fix Explorer/Control Panel language too (explorer.exe only, auto-reverts)",
                  WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                  15, 204, 460, 20, parent, (HMENU)ID_TEMP_SHELL_CHK, g_hInst, NULL);
    g_hPersistShellChk = CreateWindowW(L"BUTTON",
                  L"...instead make it permanent (persists after logoff)",
                  WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                  35, 226, 400, 20, parent, (HMENU)ID_PERSIST_SHELL_CHK, g_hInst, NULL);

    CreateWindowW(L"STATIC", L"User (DOMAIN\\Name or .\\Name):", WS_CHILD | WS_VISIBLE,
                  15, 254, 220, 18, parent, NULL, g_hInst, NULL);
    g_hUserEdit = CreateWindowW(L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER,
                  15, 274, 220, 24, parent, (HMENU)ID_USER_EDIT, g_hInst, NULL);

    CreateWindowW(L"STATIC", L"Password:", WS_CHILD | WS_VISIBLE,
                  250, 254, 100, 18, parent, NULL, g_hInst, NULL);
    g_hPassEdit = CreateWindowW(L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_PASSWORD,
                  250, 274, 220, 24, parent, (HMENU)ID_PASS_EDIT, g_hInst, NULL);

    // ---- Панель шаблонов: сохранение/загрузка/удаление наборов настроек ----
    CreateWindowW(L"STATIC", L"Templates (double-click to load):", WS_CHILD | WS_VISIBLE,
                  15, 308, 300, 18, parent, NULL, g_hInst, NULL);
    g_hTemplateList = CreateWindowW(L"LISTBOX", L"",
                  WS_CHILD | WS_VISIBLE | WS_BORDER | LBS_NOTIFY | WS_VSCROLL,
                  15, 328, 220, 80, parent, (HMENU)ID_TEMPLATE_LIST, g_hInst, NULL);

    CreateWindowW(L"STATIC", L"Name:", WS_CHILD | WS_VISIBLE,
                  250, 328, 100, 18, parent, NULL, g_hInst, NULL);
    g_hTemplateNameEdit = CreateWindowW(L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER,
                  250, 346, 150, 24, parent, (HMENU)ID_TEMPLATE_NAME_EDIT, g_hInst, NULL);
    CreateWindowW(L"BUTTON", L"Save", WS_CHILD | WS_VISIBLE,
                  410, 345, 70, 26, parent, (HMENU)ID_TEMPLATE_SAVE_BTN, g_hInst, NULL);
    CreateWindowW(L"BUTTON", L"Delete", WS_CHILD | WS_VISIBLE,
                  490, 345, 70, 26, parent, (HMENU)ID_TEMPLATE_DELETE_BTN, g_hInst, NULL);

    g_hLaunchBtn = CreateWindowW(L"BUTTON", L"Launch", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                  15, 418, 120, 32, parent, (HMENU)ID_LAUNCH_BTN, g_hInst, NULL);
    CreateWindowW(L"BUTTON", L"Create .bat script...", WS_CHILD | WS_VISIBLE,
                  145, 418, 160, 32, parent, (HMENU)ID_CREATE_BAT_BTN, g_hInst, NULL);

    CreateWindowW(L"STATIC", L"Log:", WS_CHILD | WS_VISIBLE,
                  15, 458, 100, 18, parent, NULL, g_hInst, NULL);
    g_hLogEdit = CreateWindowW(L"EDIT", L"",
                  WS_CHILD | WS_VISIBLE | WS_BORDER | ES_MULTILINE | ES_READONLY |
                  ES_AUTOVSCROLL | WS_VSCROLL,
                  15, 478, 590, 105, parent, (HMENU)ID_LOG_EDIT, g_hInst, NULL);
}

static void CreatePage2Controls(HWND parent)
{
    CreateWindowW(L"STATIC",
                  L"Full picture: every program in System32 and which languages "
                  L"have a translation for it. Double-click a row to load it into "
                  L"the Launch tab.",
                  WS_CHILD | WS_VISIBLE, 15, 15, 590, 18, parent, NULL, g_hInst, NULL);

    CreateWindowW(L"STATIC", L"Filter:", WS_CHILD | WS_VISIBLE,
                  15, 40, 45, 18, parent, NULL, g_hInst, NULL);
    g_hFilterEdit = CreateWindowW(L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER,
                  60, 38, 250, 24, parent, (HMENU)ID_FILTER_EDIT, g_hInst, NULL);

    g_hScanBtn = CreateWindowW(L"BUTTON", L"Rescan",
                  WS_CHILD | WS_VISIBLE, 320, 37, 100, 26, parent, (HMENU)ID_SCAN_BTN, g_hInst, NULL);

    g_hCoverageList = CreateWindowW(WC_LISTVIEWW, L"",
                  WS_CHILD | WS_VISIBLE | WS_BORDER | LVS_REPORT | LVS_SINGLESEL,
                  15, 75, 590, 400, parent, (HMENU)ID_COVERAGE_LIST, g_hInst, NULL);
    ListView_SetExtendedListViewStyle(g_hCoverageList, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);

    LVCOLUMNW col = {0};
    col.mask = LVCF_TEXT | LVCF_WIDTH;
    col.cx = 200;
    col.pszText = L"Program (System32\\*.exe)";
    SendMessageW(g_hCoverageList, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);

    col.cx = 60;
    col.pszText = L"Count";
    SendMessageW(g_hCoverageList, LVM_INSERTCOLUMNW, 1, (LPARAM)&col);

    col.cx = 320;
    col.pszText = L"Languages available";
    SendMessageW(g_hCoverageList, LVM_INSERTCOLUMNW, 2, (LPARAM)&col);

    g_hSummaryLabel = CreateWindowW(L"STATIC",
                  L"Opening this tab scans automatically on first view — click "
                  L"Rescan any time to refresh.",
                  WS_CHILD | WS_VISIBLE, 15, 480, 590, 55, parent, (HMENU)ID_SUMMARY_LABEL, g_hInst, NULL);
}

// Переключает видимую вкладку и, при первом открытии Language Coverage,
// запускает сканирование. Вынесено в отдельную функцию, так как вызывается
// и из TCN_SELCHANGE (пользователь щёлкнул по вкладке), и программно —
// при двойном клике по строке покрытия (перенос на вкладку Launch).
static void SwitchToTab(int sel)
{
    SendMessageW(g_hTab, TCM_SETCURSEL, sel, 0);
    ShowWindow(g_hPage1, sel == 0 ? SW_SHOW : SW_HIDE);
    ShowWindow(g_hPage2, sel == 1 ? SW_SHOW : SW_HIDE);

    if (sel == 1 && !g_coverageScanned) {
        g_coverageScanned = TRUE;
        ScanFullCoverage();
    }
}

// Обрабатывает двойной клик по строке таблицы покрытия: переносит имя
// программы на вкладку Launch, заполняет выпадающий список языка ТОЛЬКО
// теми языками, для которых реально есть перевод именно у этой программы,
// и переключает пользователя на вкладку Launch, чтобы сразу продолжить.
static void OnCoverageDoubleClick(int displayedRow)
{
    if (displayedRow < 0) return;

    LVITEMW li = {0};
    li.mask = LVIF_PARAM;
    li.iItem = displayedRow;
    SendMessageW(g_hCoverageList, LVM_GETITEMW, 0, (LPARAM)&li);
    int cacheIdx = (int)li.lParam;
    if (cacheIdx < 0 || cacheIdx >= g_coverageRowCount) return;

    CoverageRow* row = &g_coverageRows[cacheIdx];

    SetWindowTextW(g_hTargetEdit, row->program);
    SetWindowTextW(g_hArgsEdit, L"");

    // Заполняем выпадающий список языка только доступными для этой
    // программы вариантами (парсим "de-DE, pl-PL, ru-RU" по запятой).
    SendMessageW(g_hLangEdit, CB_RESETCONTENT, 0, 0);
    if (row->count > 0) {
        wchar_t langsCopy[2048];
        wcscpy_s(langsCopy, 2048, row->langs);
        wchar_t* context = NULL;
        wchar_t* tok = wcstok_s(langsCopy, L", ", &context);
        wchar_t firstLang[64] = L"";
        while (tok != NULL) {
            SendMessageW(g_hLangEdit, CB_ADDSTRING, 0, (LPARAM)tok);
            if (wcslen(firstLang) == 0) wcscpy_s(firstLang, 64, tok);
            tok = wcstok_s(NULL, L", ", &context);
        }
        SetWindowTextW(g_hLangEdit, firstLang);
    } else {
        SendMessageW(g_hLangEdit, CB_ADDSTRING, 0, (LPARAM)L"en-US");
        SetWindowTextW(g_hLangEdit, L"en-US");
    }

    Log(L"[INFO] Loaded %ls into Launch tab (%d language(s) available).",
        row->program, row->count);

    SwitchToTab(0);
}

// Страницы вкладок (g_hPage1/g_hPage2) — это просто окна-контейнеры для
// группировки элементов управления. В Win32 сообщения WM_COMMAND (клик по
// кнопке, изменение текста) и WM_NOTIFY (двойной клик по списку) отправляются
// НЕПОСРЕДСТВЕННОМУ родителю элемента управления — то есть странице, а не
// главному окну. Обычный класс "STATIC" эти сообщения дальше не передаёт —
// они "проглатываются". PanelWndProc решает это, пересылая оба типа
// сообщений напрямую в главное окно (g_hMain), где их и обрабатывает
// основной WndProc — без этого ни кнопки, ни фильтр, ни двойной клик на
// страницах вкладок не работали бы вообще.
static LRESULT CALLBACK PanelWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    if (msg == WM_COMMAND || msg == WM_NOTIFY) {
        return SendMessageW(g_hMain, msg, wParam, lParam);
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg) {
    case WM_CREATE: {
        g_hTab = CreateWindowW(WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE,
                                5, 5, 630, 635, hwnd, (HMENU)ID_TAB, g_hInst, NULL);

        TCITEMW tie = {0};
        tie.mask = TCIF_TEXT;
        tie.pszText = L"Launch";
        SendMessageW(g_hTab, TCM_INSERTITEMW, 0, (LPARAM)&tie);
        tie.pszText = L"Language Coverage";
        SendMessageW(g_hTab, TCM_INSERTITEMW, 1, (LPARAM)&tie);

        g_hPage1 = CreateWindowW(L"LangLauncherPanelWnd", L"", WS_CHILD | WS_VISIBLE,
                                  15, 30, 610, 605, hwnd, NULL, g_hInst, NULL);
        g_hPage2 = CreateWindowW(L"LangLauncherPanelWnd", L"", WS_CHILD,
                                  15, 30, 610, 605, hwnd, NULL, g_hInst, NULL);

        CreatePage1Controls(g_hPage1);
        CreatePage2Controls(g_hPage2);

        LoadConfig();
        RefreshTemplateListBox();
        if (wcslen(g_currentLang) > 0) {
            SendMessageW(g_hLangEdit, CB_ADDSTRING, 0, (LPARAM)g_currentLang);
            SetWindowTextW(g_hLangEdit, g_currentLang);
        }
        Log(L"UI Language Launcher v%ls started.", APP_VERSION);
        return 0;
    }

    case WM_NOTIFY: {
        NMHDR* nm = (NMHDR*)lParam;
        if (nm->hwndFrom == g_hTab && nm->code == TCN_SELCHANGE) {
            int sel = (int)SendMessageW(g_hTab, TCM_GETCURSEL, 0, 0);
            SwitchToTab(sel);
        } else if (nm->hwndFrom == g_hCoverageList && nm->code == NM_DBLCLK) {
            NMITEMACTIVATE* nmia = (NMITEMACTIVATE*)lParam;
            OnCoverageDoubleClick(nmia->iItem);
        }
        return 0;
    }

    case WM_COMMAND: {
        int id = LOWORD(wParam);
        int notifyCode = HIWORD(wParam);

        if (id == ID_BROWSE_BTN) OnBrowse();
        else if (id == ID_LAUNCH_BTN) DoLaunch();
        else if (id == ID_CREATE_BAT_BTN) OnCreateBatScript();
        else if (id == ID_SCAN_BTN) ScanFullCoverage();
        else if (id == ID_FILTER_EDIT && notifyCode == EN_CHANGE) {
            wchar_t filterText[128];
            GetWindowTextW(g_hFilterEdit, filterText, 128);
            RefilterCoverageList(filterText);
        }
        else if (id == ID_TEMPLATE_SAVE_BTN) OnSaveTemplate();
        else if (id == ID_TEMPLATE_DELETE_BTN) OnDeleteTemplate();
        else if (id == ID_TEMPLATE_LIST && notifyCode == LBN_DBLCLK) {
            int idx = (int)SendMessageW(g_hTemplateList, LB_GETCURSEL, 0, 0);
            if (idx != LB_ERR) OnLoadTemplate(idx);
        }
        return 0;
    }

    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance,
                     PWSTR pCmdLine, int nCmdShow)
{
    (void)hPrevInstance; (void)pCmdLine;
    g_hInst = hInstance;

    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_TAB_CLASSES | ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&icc);

    WNDCLASSW wc = {0};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = L"LangLauncherGuiWnd";
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    RegisterClassW(&wc);

    // Отдельный класс для страниц вкладок — только пересылает WM_COMMAND и
    // WM_NOTIFY в главное окно (см. комментарий у PanelWndProc выше).
    WNDCLASSW panelWc = {0};
    panelWc.lpfnWndProc = PanelWndProc;
    panelWc.hInstance = hInstance;
    panelWc.lpszClassName = L"LangLauncherPanelWnd";
    panelWc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    panelWc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    RegisterClassW(&panelWc);

    wchar_t windowTitle[64];
    swprintf(windowTitle, 64, L"UI Language Launcher v%ls", APP_VERSION);

    g_hMain = CreateWindowW(L"LangLauncherGuiWnd", windowTitle,
                             WS_OVERLAPPEDWINDOW & ~WS_MAXIMIZEBOX & ~WS_THICKFRAME,
                             CW_USEDEFAULT, CW_USEDEFAULT, 660, 710,
                             NULL, NULL, hInstance, NULL);

    ShowWindow(g_hMain, nCmdShow);
    UpdateWindow(g_hMain);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
