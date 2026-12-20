// langhook.c — DLL для Force EN. Встраивается в exe как ресурс и извлекается во
// временную папку только когда опция включена. Вызывается удалённым потоком в
// целевом процессе и выставляет предпочтительные UI-языки сначала процессу, а затем
// и потокам: ресурсы выбираются по списку ТЕКУЩЕГО ПОТОКА, а процессный список
// подхватывают только те потоки, у которых своего списка нет.
//
// Никакого CRT, одна зависимость — kernel32 (SetProcessPreferredUILanguages есть
// с Vista). Компилируется дважды: x86 и x64, — внедриться можно только в процесс
// той же битности.
#include <windows.h>


static PCZZWSTR g_langs = NULL;      // список, заданный первым успешным ApplyLangW
static wchar_t g_store[6 * 85 + 2];  // собственная копия списка: память инжектора освобождается сразу

// Копирует ZZWSTR в g_store (параметр живёт в чужой памяти, которую инжектор скоро освободит —
// указатель на неё в DLL_THREAD_ATTACH роняет каждый новый поток цели).
static int KeepLangs(PCZZWSTR langs) {
    const size_t n = sizeof(g_store) / sizeof(g_store[0]);
    for (size_t i = 0; i < n; ++i) {
        g_store[i] = langs[i];
        if (i == 0 && !langs[0]) return 0;
        if (i > 0 && !langs[i] && !langs[i - 1]) { g_langs = g_store; return 1; }
    }
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved) {
    (void)h; (void)reserved;
    // DisableThreadLibraryCalls здесь вызывать нельзя: каждому новому потоку целевого
    // процесса нужен свой потоковый список, иначе оснастка наполовину останется русской.
    if (reason == DLL_THREAD_ATTACH && g_langs)
        SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, g_langs, NULL);
    return TRUE;
}

// lpParameter — указатель на double-null-terminated список имён языков (ZZWSTR),
// подготовленный в памяти целевого процесса. Возвращает 1 при успехе: его читает
// инжектор через GetExitCodeThread.
// Без CRT: _wcsicmp тянул бы msvcrt, а хук намеренно линкуется с -nostdlib.
static int CiEq(const wchar_t* a, const wchar_t* b) {
    for (;; ++a, ++b) {
        wchar_t x = *a, y = *b;
        if (x >= L'A' && x <= L'Z') x = (wchar_t)(x + 32);
        if (y >= L'A' && y <= L'Z') y = (wchar_t)(y + 32);
        if (x != y) return 0;
        if (!x) return 1;
    }
}

// Возвращает 1 только если язык реально принят: SetProcessPreferredUILanguages может
// «успешно» вернуть TRUE и пустой список, когда запрошенного языка в системе нет как
// языкового пакета — тогда оснастка осталась бы на языке системы, а инжектор ошибся бы
// выводом. Поэтому список проверяется обратно через GetProcessPreferredUILanguages.
BOOL WINAPI ApplyLangW(LPVOID lpParameter) {
    PCZZWSTR langs = (PCZZWSTR)lpParameter;
    if (!langs || !*langs) return FALSE;
    if (!SetProcessPreferredUILanguages(MUI_LANGUAGE_NAME, langs, NULL)) return FALSE;
    // MSDN-порядок аргументов: (flags, pulNumLanguages, pwszBuffer, pcchBuffer)
    ULONG n = 0, chars = 0;
    if (!GetProcessPreferredUILanguages(MUI_LANGUAGE_NAME, &n, NULL, &chars) || !chars) return FALSE;
    wchar_t buf[6 * 85];                      // до шести языков по LOCALE_NAME_MAX_LENGTH
    if (chars > (ULONG)(sizeof(buf) / sizeof(buf[0]))) return FALSE;
    n = 0; chars = (ULONG)(sizeof(buf) / sizeof(buf[0]));
    if (!GetProcessPreferredUILanguages(MUI_LANGUAGE_NAME, &n, buf, &chars)) return FALSE;
    if (!(n >= 1 && CiEq(buf, langs))) return FALSE;
    if (!KeepLangs(langs)) return FALSE;               // для DLL_THREAD_ATTACH
    SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, langs, NULL);   // этот поток
    return TRUE;
}
