// Таблица строк интерфейса. Все тексты берутся через Tr()/Fmt() — это задел под
// мультиязычность (позже подключим внешние языковые файлы по ключам).
#pragma once
#include <string>

#define STRING_TABLE(X) \
  X(APP_TITLE, L"Аудитор учётных записей Windows") \
  X(COL_NAME, L"Пользователь") \
  X(COL_FULL, L"Полное имя") \
  X(COL_ACCT, L"Учётная запись") \
  X(COL_CREATED, L"Создана") \
  X(COL_SESSION, L"Сессия") \
  X(COL_LOGON, L"Вход (текущий)") \
  X(COL_IDLE, L"Простой") \
  X(COL_LASTLOGON, L"Последний вход") \
  X(COL_GROUPS, L"Группы") \
  X(COL_COMMENT, L"Описание") \
  X(MENU_FILE, L"Файл") \
  X(MENU_REFRESH, L"Обновить\tF5") \
  X(MENU_EXIT, L"Выход") \
  X(MENU_USER, L"Пользователь") \
  X(MENU_DETAILS, L"Сведения и история входов\tEnter") \
  X(MENU_HELP, L"Справка") \
  X(MENU_ABOUT, L"О программе") \
  X(ABOUT_TEXT, L"WinUser Auditor\nПортабл-аудитор локальных учётных записей Windows.\nhttps://github.com/srebeekiv/winuser-auditor") \
  X(ERR_TITLE, L"Ошибка") \
  X(ERR_ENUM, L"Не удалось получить список пользователей (NetUserEnum, код %lu).") \
  X(ACCT_ENABLED, L"Включена") \
  X(ACCT_DISABLED, L"Отключена") \
  X(ACCT_LOCKED, L"заблокирована") \
  X(NEVER, L"никогда") \
  X(DASH, L"—") \
  X(STATUS_MAIN, L" Пользователей: %u   В сессиях: %d   Обновлено: %ls") \
  X(SES_ACTIVE, L"Активна") \
  X(SES_CONNECTED, L"Подключена") \
  X(SES_CONNECTQUERY, L"Подключается") \
  X(SES_SHADOW, L"Теневая") \
  X(SES_DISCONNECTED, L"Отключена") \
  X(SES_IDLE, L"Простой") \
  X(SES_LISTEN, L"Ожидание") \
  X(SES_RESET, L"Сброс") \
  X(SES_DOWN, L"Отказ") \
  X(SES_INIT, L"Инициализация") \
  X(SES_UNKNOWN, L"?") \
  X(SES_LINE, L"%ls; вход: %ls; простой: %ls") \
  X(SES_NONE, L"нет активной сессии") \
  X(DUR_LT_MIN, L"< 1 мин") \
  X(DUR_SEC, L"%llu с") \
  X(DUR_MIN, L"%llu мин") \
  X(DUR_HM, L"%llu ч %llu мин") \
  X(DUR_DH, L"%llu д %llu ч") \
  X(DET_TITLE, L"Пользователь: %ls") \
  X(DET_F_LOGON, L"Входы") \
  X(DET_F_LOGOFF, L"Выходы") \
  X(DET_F_FAIL, L"Ошибки входа") \
  X(DET_F_HIDENET, L"Скрыть сетевые входы") \
  X(DET_REFRESH, L"Обновить") \
  X(DET_ENABLE_AUDIT, L"Включить аудит входа…") \
  X(INF_STATE, L"Учётная запись") \
  X(INF_LASTLOGON, L"Последний вход") \
  X(INF_CREATED, L"Создана") \
  X(CR_UNKNOWN, L"неизвестна") \
  X(CR_EVENT, L"событие 4720") \
  X(CR_PROFILE, L"по папке профиля, приблизительно") \
  X(INF_GROUPS, L"Группы") \
  X(INF_SESSION, L"Текущая сессия") \
  X(INF_COMMENT, L"Описание") \
  X(H_TIME, L"Время") \
  X(H_EVENT, L"Событие") \
  X(H_LTYPE, L"Тип входа") \
  X(H_ORIGIN, L"Откуда") \
  X(H_IP, L"IP-адрес") \
  X(H_WS, L"Рабочая станция") \
  X(H_PROC, L"Процесс") \
  X(H_DUR, L"Длительность") \
  X(H_DETAILS, L"Подробности") \
  X(EV_LOGON, L"Вход") \
  X(EV_LOGOFF, L"Выход (сеанс завершён)") \
  X(EV_LOGOFF_USER, L"Выход (по инициативе пользователя)") \
  X(EV_FAIL, L"Ошибка входа") \
  X(LT_2, L"Интерактивный") \
  X(LT_3, L"Сетевой") \
  X(LT_4, L"Пакетный") \
  X(LT_5, L"Служба") \
  X(LT_7, L"Разблокировка") \
  X(LT_8, L"Сетевой (открытый текст)") \
  X(LT_9, L"Новые учётные данные") \
  X(LT_10, L"Удалённый интерактивный (RDP)") \
  X(LT_11, L"Интерактивный (кэш)") \
  X(LT_12, L"RDP (кэш)") \
  X(LT_13, L"Разблокировка (кэш)") \
  X(LT_OTHER, L"Тип %d") \
  X(OR_LOCAL, L"Локально") \
  X(OR_RDP, L"Удалённо (RDP)") \
  X(OR_NET, L"По сети") \
  X(OR_SERVICE, L"Служба / система") \
  X(OR_REMOTE, L"Удалённо") \
  X(FR_BADPW, L"Неверный пароль") \
  X(FR_NOUSER, L"Пользователь не существует") \
  X(FR_LOCKED, L"Учётная запись заблокирована") \
  X(FR_DISABLED, L"Учётная запись отключена") \
  X(FR_HOURS, L"Вне разрешённого времени") \
  X(FR_WS, L"Вход с этого компьютера запрещён") \
  X(FR_PWEXP, L"Срок действия пароля истёк") \
  X(FR_ACCEXP, L"Срок действия учётной записи истёк") \
  X(FR_MUSTCHG, L"Требуется смена пароля") \
  X(FR_CODE, L"Код %ls") \
  X(SESSION_ID, L"Сеанс %ls") \
  X(ST_LOADING, L"Загрузка событий… (просмотрено: %u)") \
  X(ST_DONE, L"Показано: %u из %u") \
  X(ST_TRUNC, L"; достигнут лимит, загружены %u последних событий") \
  X(ST_EMPTY, L"События для этого пользователя не найдены.") \
  X(ST_ERR_ACCESS, L"Нет доступа к журналу Security. Запустите программу от имени администратора.") \
  X(ST_ERR_GENERIC, L"Ошибка чтения журнала Security (код %lu).") \
  X(AU_LOGON_OFF, L"Аудит успешных входов/выходов выключен — эти события не записываются в журнал.") \
  X(AU_FAIL_OFF, L"Аудит неудачных входов выключен — такие попытки не записываются.") \
  X(AU_CONFIRM, L"Включить аудит успехов и ошибок для подкатегорий «Вход в систему» и «Выход из системы»?\n\nЭто изменит локальную политику аудита компьютера.") \
  X(AU_FAIL, L"Не удалось изменить политику аудита (код %lu).") \
  X(MENU_PROPS, L"Свойства учётной записи\tF4") \
  X(PRP_TITLE, L"Свойства: %ls") \
  X(PRP_NAME, L"Имя учётной записи") \
  X(PRP_NAME_HINT, L"до 20 символов; нельзя «\" / \\ [ ] : | < > + = ; , ? *» и точку на конце") \
  X(PRP_FULL, L"Полное имя") \
  X(PRP_COMMENT, L"Описание") \
  X(PRP_STATE, L"Состояние") \
  X(PRP_DISABLE, L"Учётная запись отключена") \
  X(PRP_UNLOCK, L"Разблокировать учётную запись") \
  X(PRP_NEVER, L"Пароль никогда не истекает") \
  X(PRP_PWD_SET, L"Установить новый пароль") \
  X(PRP_PWD, L"Новый пароль") \
  X(PRP_PWD_REPEAT, L"Повторите пароль") \
  X(PRP_GROUPS, L"Членство в локальных группах") \
  X(PRP_COL_GROUP, L"Группа") \
  X(PRP_APPLY, L"Применить") \
  X(PRP_CANCEL, L"Отмена") \
  X(PRP_LOCKED_NOTE, L"Учётная запись заблокирована неудачными входами") \
  X(PRJ_HEAD, L"Будут выполнены изменения:") \
  X(PRJ_NONE, L"Изменений нет.") \
  X(PRJ_RENAME, L"имя учётной записи: «%ls» → «%ls»") \
  X(PRJ_FULLNAME, L"полное имя: «%ls»") \
  X(PRJ_COMMENT, L"описание: «%ls»") \
  X(PRJ_PASSWORD, L"установить новый пароль") \
  X(PRJ_GROUP_ADD, L"добавить в группу «%ls»") \
  X(PRJ_GROUP_DEL, L"исключить из группы «%ls»") \
  X(PRJ_DISABLE, L"отключить учётную запись") \
  X(PRJ_ENABLE, L"включить учётную запись") \
  X(PRJ_NEVER, L"пароль перестанет истекать") \
  X(PRJ_EXPIRES, L"пароль снова будет истекать по политике") \
  X(PRJ_UNLOCK, L"разблокировать учётную запись") \
  X(PRJ_CONFIRM, L"Применить к учётной записи «%ls»?") \
  X(PRJ_RISKY, L"Внимание: учётная запись перестанет быть администратором этой машины.") \
  X(PRJ_UNDO, L"Отменить отдельные изменения после применения нельзя — только вернуть значения вручную.") \
  X(EN_NAME_EMPTY, L"Имя учётной записи не может быть пустым.") \
  X(EN_NAME_LONG, L"Имя учётной записи длиннее 20 символов.") \
  X(EN_NAME_CHAR, L"В имени учётной записи нельзя использовать символ «%lc».") \
  X(EN_NAME_DOT, L"Имя учётной записи не может заканчиваться точкой.") \
  X(EN_NAME_SPACE, L"Имя не может начинаться или заканчиваться пробелом.") \
  X(EN_NAME_TAKEN, L"Учётная запись или локальная группа с таким именем уже есть.") \
  X(EN_PWD_MISMATCH, L"Пароль и подтверждение не совпадают.") \
  X(EN_PWD_EMPTY, L"Введите новый пароль и подтверждение.") \
  X(EN_GROUPS, L"Не удалось получить список локальных групп (код %lu).") \
  X(OP_RENAME, L"Смена имени") \
  X(OP_FULLNAME, L"Полное имя") \
  X(OP_COMMENT, L"Описание") \
  X(OP_FLAGS, L"Свойства учётной записи") \
  X(OP_PASSWORD, L"Пароль") \
  X(OP_GROUP_ADD, L"Добавление в группу") \
  X(OP_GROUP_DEL, L"Исключение из группы") \
  X(ST_OP_FAIL, L"%ls: %ls (код %lu)") \
  X(ST_PARTIAL, L"Применено частично, %d операций с ошибкой:") \
  X(ST_FAILED, L"Не применено (%d операций с ошибкой):") \
  X(ST_ALL_OK, L"Готово: изменения применены.")

enum StrId {
#define X(id, txt) S_##id,
    STRING_TABLE(X)
#undef X
    S__COUNT
};

const wchar_t* Tr(StrId id);
std::wstring Fmt(StrId id, ...);   // форматирование: используйте %ls для строк
