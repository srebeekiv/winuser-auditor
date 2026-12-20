#include "forcelang.h"

#include <tlhelp32.h>

#include <cstring>   // memcpy в PeBitness

#include <cstdio>
#include <vector>

#define IDR_LANGHOOK_X86 101
#define IDR_LANGHOOK_X64 102
#define HOOK_EXPORT "ApplyLangW"
#define STAGE_WAIT 5000   // мс на удалённый поток: зависнуть из-за хука оснастка не должна

static std::wstring g_hookPath;   // куда извлекали хук — для диагностики

static const wchar_t* kHookName =
#ifdef _WIN64
    L"winuser-auditor-langhook-0.9.6-x64.dll";
#else
    L"winuser-auditor-langhook-0.9.6-x86.dll";
#endif

static bool ReadRes(DWORD id, const void*& data, DWORD& size) {
    HRSRC r = FindResourceW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(id), RT_RCDATA);
    if (!r) return false;
    HGLOBAL g = LoadResource(GetModuleHandleW(nullptr), r);
    if (!g) return false;
    data = LockResource(g);
    size = SizeofResource(GetModuleHandleW(nullptr), r);
    return data && size > 0x40;
}

static bool WriteFileAll(const std::wstring& path, const void* data, DWORD size) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_HIDDEN, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    const char* p = reinterpret_cast<const char*>(data);
    bool ok = true;
    while (size) {
        DWORD done = 0;
        if (!WriteFile(f, p, size > 0x8000 ? 0x8000 : size, &done, nullptr) || !done) { ok = false; break; }
        p += done; size -= done;
    }
    CloseHandle(f);
    return ok;
}

// Путь к хуку: извлекаем RCDATA по требованию. Файл переиспользуется, пока совпадает
// размер (удалить его после запуска нельзя — он отображён в процесс оснастки).
static std::wstring EnsureHookFile(DWORD& err) {
    const void* data = nullptr;
    DWORD size = 0;
    if (!ReadRes(sizeof(void*) == 8 ? IDR_LANGHOOK_X64 : IDR_LANGHOOK_X86, data, size)) {
        err = ERROR_RESOURCE_DATA_NOT_FOUND;
        return std::wstring();
    }
    wchar_t tmp[MAX_PATH * 2] = L"";
    DWORD n = GetTempPathW((DWORD)(sizeof(tmp) / sizeof(tmp[0])), tmp);
    std::wstring dir = n ? std::wstring(tmp) : std::wstring(L"C:\\Windows\\Temp\\");
    std::wstring path = dir + kHookName;
    WIN32_FILE_ATTRIBUTE_DATA fa = {};
    if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fa) &&
        fa.nFileSizeLow == size && fa.nFileSizeHigh == 0) { g_hookPath = path; return path; }
    if (!WriteFileAll(path, data, size)) { err = GetLastError(); return std::wstring(); }
    err = 0;
    g_hookPath = path;
    return path;
}

std::wstring HookFilePath() { return g_hookPath; }

// en-US ищется именно в машинном списке языков: он означает «в образе Windows есть
// английские MUI-ресурсы». Пользовательский и системный списки могут быть русскими и при
// установленном пакете — по ним судить нельзя.
// GetMachinePreferredUILanguages нет в заголовках MinGW (в Windows SDK есть), берём из
// kernel32 на ходу — функция там с Vista.
typedef BOOL(WINAPI* GetMpulFn)(DWORD, PULONG, PZZWSTR, PULONG);

static bool MachineHasEnUs() {
    GetMpulFn fn = reinterpret_cast<GetMpulFn>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetMachinePreferredUILanguages"));
    if (!fn) return true;   // проверить нечем: не считаем это отсутствием пакета
    ULONG n = 0, chars = 0;
    if (!fn(MUI_LANGUAGE_NAME, &n, nullptr, &chars) || !chars) return false;
    std::vector<wchar_t> buf(chars + 2, L'\0');
    n = 0;
    if (!fn(MUI_LANGUAGE_NAME, &n, &buf[0], &chars)) return false;
    for (const wchar_t* p = &buf[0]; *p; p += wcslen(p) + 1)
        if (_wcsicmp(p, L"en-US") == 0 || _wcsicmp(p, L"en") == 0) return true;
    return false;
}

int PeBitness(const std::wstring& path) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return 0;
    BYTE head[0x200] = {};
    DWORD got = 0;
    int bits = 0;
    if (ReadFile(f, head, sizeof(head), &got, nullptr) && got > 0x40 && head[0] == 'M' && head[1] == 'Z') {
        DWORD pe = 0;
        memcpy(&pe, head + 0x3c, sizeof(pe));
        if (pe + 6 <= got) {
            WORD machine = 0;
            memcpy(&machine, head + pe + 4, sizeof(machine));
            if (machine == 0x8664) bits = 64;
            else if (machine == 0x14c) bits = 32;
        }
    }
    CloseHandle(f);
    return bits;
}

LangProbe ProbeEn(const std::wstring& sysDir, const wchar_t* host) {
    LangProbe pr;
    pr.installed = MachineHasEnUs();
    pr.folderPath = sysDir + L"en-US\\";
    pr.folder = GetFileAttributesW(pr.folderPath.c_str()) != INVALID_FILE_ATTRIBUTES;
    // имя файла ресурсов — полное имя модуля + .mui (mmc.exe.mui, control.exe.mui), не «mmc.mui»
    pr.muiPath = pr.folderPath + host + L".mui";
    pr.mui = GetFileAttributesW(pr.muiPath.c_str()) != INVALID_FILE_ATTRIBUTES;
    return pr;
}

static BYTE* RemoteModuleBase(DWORD pid, const wchar_t* dllPath) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return nullptr;
    MODULEENTRY32W me = { sizeof(me) };
    const wchar_t* name = wcsrchr(dllPath, L'\\');
    name = name ? name + 1 : dllPath;
    BYTE* base = nullptr;
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, name) == 0) { base = me.modBaseAddr; break; }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return base;
}

static bool RemoteCall(HANDLE proc, LPTHREAD_START_ROUTINE start, LPVOID arg, DWORD& err,
                       DWORD* result = nullptr) {
    HANDLE th = CreateRemoteThread(proc, nullptr, 0, start, arg, 0, nullptr);
    if (!th) { err = GetLastError(); return false; }
    DWORD w = WaitForSingleObject(th, STAGE_WAIT);
    if (w == WAIT_TIMEOUT) { CloseHandle(th); err = ERROR_TIMEOUT; return false; }
    if (result) GetExitCodeThread(th, result);
    CloseHandle(th);
    err = 0;
    return true;
}

ForcedLaunch RunForcedLang(const std::wstring& exe, const std::wstring& cmdLine,
                           const std::wstring& workDir, const wchar_t* lang) {
    ForcedLaunch out;
    DWORD err = 0;
    std::wstring hook = EnsureHookFile(err);
    if (hook.empty()) { out.err = err ? err : ERROR_FILE_NOT_FOUND; out.stage = (wchar_t*)L"hook"; return out; }

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.wShowWindow = SW_SHOWNORMAL;
    si.dwFlags = STARTF_USESHOWWINDOW;
    PROCESS_INFORMATION pi = {};
    std::wstring cmd = cmdLine;
    if (!CreateProcessW(exe.c_str(), &cmd[0], nullptr, nullptr, FALSE, CREATE_SUSPENDED,
                        nullptr, workDir.empty() ? nullptr : workDir.c_str(), &si, &pi)) {
        out.err = GetLastError();
        out.stage = (wchar_t*)L"create";
        return out;
    }
    out.launched = true;
    out.err = 0;

    do {   // любая ступень может не удаться — оснастку всё равно запускаем
        SIZE_T pathBytes = (hook.size() + 1) * sizeof(wchar_t);
        LPVOID rPath = VirtualAllocEx(pi.hProcess, nullptr, pathBytes, MEM_COMMIT | MEM_RESERVE,
                                      PAGE_READWRITE);
        if (!rPath) { out.err = GetLastError(); out.stage = (wchar_t*)L"alloc"; break; }
        if (!WriteProcessMemory(pi.hProcess, rPath, hook.c_str(), pathBytes, nullptr)) {
            out.err = GetLastError();
            VirtualFreeEx(pi.hProcess, rPath, 0, MEM_RELEASE);
            out.stage = (wchar_t*)L"write";
            break;
        }
        FARPROC loadLib = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
        if (!loadLib) { out.err = ERROR_PROC_NOT_FOUND; out.stage = (wchar_t*)L"loadlib"; break; }
        if (!RemoteCall(pi.hProcess, reinterpret_cast<LPTHREAD_START_ROUTINE>(loadLib), rPath, err)) {
            out.err = err; out.stage = (wchar_t*)L"loadlib"; break;
        }
        VirtualFreeEx(pi.hProcess, rPath, 0, MEM_RELEASE);

        BYTE* rBase = RemoteModuleBase(pi.dwProcessId, hook.c_str());
        HMODULE loc = LoadLibraryExW(hook.c_str(), nullptr, DONT_RESOLVE_DLL_REFERENCES);
        FARPROC locFn = loc ? GetProcAddress(loc, HOOK_EXPORT) : nullptr;
        if (!rBase || !locFn) {
            out.err = rBase ? ERROR_PROC_NOT_FOUND : ERROR_MOD_NOT_FOUND;
            if (loc) FreeLibrary(loc);
            out.stage = (wchar_t*)L"export";
            break;
        }
        ptrdiff_t rva = reinterpret_cast<BYTE*>(locFn) - reinterpret_cast<BYTE*>(loc);
        FreeLibrary(loc);

        SIZE_T langChars = wcslen(lang) + 2;            // ZZWSTR: строка + второй терминатор
        SIZE_T langBytes = langChars * sizeof(wchar_t);
        LPVOID rLang = VirtualAllocEx(pi.hProcess, nullptr, langBytes, MEM_COMMIT | MEM_RESERVE,
                                      PAGE_READWRITE);
        if (!rLang) { out.err = GetLastError(); out.stage = (wchar_t*)L"alloc2"; break; }
        std::vector<wchar_t> buf(langChars, L'\0');
        wcscpy_s(&buf[0], langChars, lang);
        if (!WriteProcessMemory(pi.hProcess, rLang, &buf[0], langBytes, nullptr)) {
            out.err = GetLastError();
            VirtualFreeEx(pi.hProcess, rLang, 0, MEM_RELEASE);
            out.stage = (wchar_t*)L"write2";
            break;
        }
        DWORD code = 0;
        LPVOID applyFn = reinterpret_cast<LPVOID>(rBase + rva);
        bool ok = RemoteCall(pi.hProcess,
                             reinterpret_cast<LPTHREAD_START_ROUTINE>(applyFn), rLang, err, &code);
        if (!ok) {
            VirtualFreeEx(pi.hProcess, rLang, 0, MEM_RELEASE);
            out.err = err; out.stage = (wchar_t*)L"apply"; break;
        }
        out.applied = code != 0;
        if (!out.applied) out.stage = (wchar_t*)L"setpul";
        // Язык процесса виден только потокам, у которых нет своего списка, а интерфейс
        // оснастки строит первичный поток — ему тот же вызов ставится APC, который
        // выполнится на нём при первом alertable-ожидании. Блок под параметр не
        // освобождается: поток прочитает его позже, после нашего выхода. 12 байт на
        // запуск — размен на то, что панель свойств окажется английской целиком.
        if (out.applied) {
            LPVOID rApc = VirtualAllocEx(pi.hProcess, nullptr, langBytes, MEM_COMMIT | MEM_RESERVE,
                                         PAGE_READWRITE);
            if (rApc && WriteProcessMemory(pi.hProcess, rApc, &buf[0], langBytes, nullptr)) {
                if (!QueueUserAPC(reinterpret_cast<PAPCFUNC>(applyFn), pi.hThread,
                                  reinterpret_cast<ULONG_PTR>(rApc)))
                    VirtualFreeEx(pi.hProcess, rApc, 0, MEM_RELEASE);
            } else if (rApc) {
                VirtualFreeEx(pi.hProcess, rApc, 0, MEM_RELEASE);
            }
        }
        VirtualFreeEx(pi.hProcess, rLang, 0, MEM_RELEASE);
    } while (false);

    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);
    // Упавший на старте процесс иначе исчезает молча: коротко ждём и запоминаем код выхода.
    if (WaitForSingleObject(pi.hProcess, 700) == WAIT_OBJECT_0) {
        out.exited = true;
        GetExitCodeProcess(pi.hProcess, &out.exitCode);
    }
    CloseHandle(pi.hProcess);
    return out;
}
