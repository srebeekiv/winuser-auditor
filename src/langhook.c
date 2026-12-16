// langhook.c — DLL для Force EN. Встраивается в exe как ресурс и извлекается во
// временную папку только когда опция включена. Вызывается удалённым потоком в
// целевом процессе и выставляет ему процессный список предпочтительных UI-языков,
// после чего MUI-ресурсы оснастка начитывает уже на этом языке.
//
// Никакого CRT, одна зависимость — kernel32 (SetProcessPreferredUILanguages есть
// с Vista). Компилируется дважды: x86 и x64, — внедриться можно только в процесс
// той же битности.
#include <windows.h>

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(h);
    return TRUE;
}

// lpParameter — указатель на double-null-terminated список имён языков (ZZWSTR),
// подготовленный в памяти целевого процесса. Возвращает 1 при успехе: его читает
// инжектор через GetExitCodeThread.
BOOL WINAPI ApplyLangW(LPVOID lpParameter) {
    PCZZWSTR langs = (PCZZWSTR)lpParameter;
    if (!langs || !*langs) return FALSE;
    return SetProcessPreferredUILanguages(MUI_LANGUAGE_NAME, langs, NULL);
}
