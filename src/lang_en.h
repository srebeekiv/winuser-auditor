#ifndef WUA_LANG_EN_H
#define WUA_LANG_EN_H
// Английская таблица: тот же набор id в том же порядке, что STRING_TABLE_RU (src/lang.h).
// Совпадение порядка и спецификаторов формата проверяет tests/test_lang.cpp.

#define STRING_TABLE_EN(X) \
  X(APP_TITLE, L"Windows Account Auditor") \
  X(COL_NAME, L"User") \
  X(COL_FULL, L"Full name") \
  X(COL_ACCT, L"Account") \
  X(COL_CREATED, L"Created") \
  X(COL_SESSION, L"Session") \
  X(COL_LOGON, L"Logon (current)") \
  X(COL_IDLE, L"Idle") \
  X(COL_LASTLOGON, L"Last logon") \
  X(COL_GROUPS, L"Groups") \
  X(COL_COMMENT, L"Comment") \
  X(MENU_FILE, L"File") \
  X(MENU_REFRESH, L"Refresh\tF5") \
  X(MENU_EXIT, L"Exit") \
  X(MENU_USER, L"User") \
  X(MENU_DETAILS, L"Details and logon history\tEnter") \
  X(MENU_HELP, L"Help") \
  X(MENU_ABOUT, L"About") \
  X(ABOUT_TEXT, L"Winuser-Auditor\nPortable auditor of local Windows accounts.\nhttps://github.com/srebeekiv/winuser-auditor") \
  X(ERR_TITLE, L"Error") \
  X(ERR_ENUM, L"Failed to enumerate users (NetUserEnum, code %lu).") \
  X(ACCT_ENABLED, L"Enabled") \
  X(ACCT_DISABLED, L"Disabled") \
  X(ACCT_LOCKED, L"locked") \
  X(NEVER, L"never") \
  X(DASH, L"-") \
  X(STATUS_MAIN, L" Users: %u   In sessions: %d   Updated: %ls") \
  X(SES_ACTIVE, L"Active") \
  X(SES_CONNECTED, L"Connected") \
  X(SES_CONNECTQUERY, L"Connecting") \
  X(SES_SHADOW, L"Shadowing") \
  X(SES_DISCONNECTED, L"Disconnected") \
  X(SES_IDLE, L"Idle") \
  X(SES_LISTEN, L"Listening") \
  X(SES_RESET, L"Reset") \
  X(SES_DOWN, L"Down") \
  X(SES_INIT, L"Initializing") \
  X(SES_UNKNOWN, L"?") \
  X(SES_LINE, L"%ls; logon: %ls; idle: %ls") \
  X(SES_NONE, L"no active session") \
  X(DUR_LT_MIN, L"< 1 min") \
  X(DUR_SEC, L"%llu s") \
  X(DUR_MIN, L"%llu min") \
  X(DUR_HM, L"%llu h %llu min") \
  X(DUR_DH, L"%llu d %llu h") \
  X(DET_TITLE, L"User: %ls") \
  X(DET_F_LOGON, L"Logons") \
  X(DET_F_LOGOFF, L"Logoffs") \
  X(DET_F_FAIL, L"Failed logons") \
  X(DET_F_HIDENET, L"Hide network logons") \
  X(DET_REFRESH, L"Refresh") \
  X(DET_ENABLE_AUDIT, L"Enable logon auditing…") \
  X(INF_STATE, L"Account") \
  X(INF_LASTLOGON, L"Last logon") \
  X(INF_CREATED, L"Created") \
  X(CR_UNKNOWN, L"unknown") \
  X(CR_EVENT, L"event 4720") \
  X(CR_PROFILE, L"from the profile folder, approximate") \
  X(INF_GROUPS, L"Groups") \
  X(INF_SESSION, L"Current session") \
  X(INF_COMMENT, L"Comment") \
  X(H_TIME, L"Time") \
  X(H_EVENT, L"Event") \
  X(H_LTYPE, L"Logon type") \
  X(H_ORIGIN, L"Origin") \
  X(H_IP, L"IP address") \
  X(H_WS, L"Workstation") \
  X(H_PROC, L"Process") \
  X(H_DUR, L"Duration") \
  X(H_DETAILS, L"Details") \
  X(EV_LOGON, L"Logon") \
  X(EV_LOGOFF, L"Logoff (session ended)") \
  X(EV_LOGOFF_USER, L"Logoff (by the user)") \
  X(EV_FAIL, L"Failed logon") \
  X(LT_2, L"Interactive") \
  X(LT_3, L"Network") \
  X(LT_4, L"Batch") \
  X(LT_5, L"Service") \
  X(LT_7, L"Unlock") \
  X(LT_8, L"Network cleartext") \
  X(LT_9, L"New credentials") \
  X(LT_10, L"Remote interactive (RDP)") \
  X(LT_11, L"Interactive cached") \
  X(LT_12, L"RDP cached") \
  X(LT_13, L"Unlock cached") \
  X(LT_OTHER, L"Type %d") \
  X(OR_LOCAL, L"Local") \
  X(OR_RDP, L"Remote (RDP)") \
  X(OR_NET, L"Network") \
  X(OR_SERVICE, L"Service / system") \
  X(OR_REMOTE, L"Remote") \
  X(FR_CODE, L"Code %ls") \
  X(SESSION_ID, L"Session %ls") \
  X(ST_LOADING, L"Loading events… (scanned: %u)") \
  X(ST_DONE, L"Shown: %u of %u") \
  X(ST_TRUNC, L"; limit reached, the last %u events were loaded") \
  X(ST_EMPTY, L"No events found for this user.") \
  X(ST_ERR_ACCESS, L"The Security log is not readable. Run the program as administrator.") \
  X(ST_ERR_GENERIC, L"Failed to read the Security log (code %lu).") \
  X(AU_LOGON_OFF, L"Auditing of successful logons and logoffs is off — those events are not logged.") \
  X(AU_FAIL_OFF, L"Auditing of failed logons is off — such attempts are not logged.") \
  X(AU_CONFIRM, L"Enable auditing of success and failure for the “Logon” and “Logoff” subcategories of the Security policy? It is written to the registry and takes effect immediately.") \
  X(AU_FAIL, L"Failed to change the audit policy (code %lu).") \
  X(MENU_PROPS, L"Account properties\tF4") \
  X(PRP_TITLE, L"Properties: %ls") \
  X(PRP_NAME, L"Account name") \
  X(PRP_NAME_HINT, L"up to 20 characters; “\" / \\ [ ] : | < > + = ; , ? *” and a trailing dot are not allowed") \
  X(PRP_FULL, L"Full name") \
  X(PRP_COMMENT, L"Comment") \
  X(PRP_STATE, L"State") \
  X(PRP_DISABLE, L"Account is disabled") \
  X(PRP_UNLOCK, L"Unlock the account") \
  X(PRP_NEVER, L"Password never expires") \
  X(PRP_HIDDEN, L"Do not show on the sign-in screen (service account)") \
  X(PRP_PWD_SET, L"Set a new password") \
  X(PRP_PWD, L"New password") \
  X(PRP_PWD_REPEAT, L"Confirm password") \
  X(PRP_GROUPS, L"Local group membership") \
  X(PRP_COL_GROUP, L"Group") \
  X(PRP_APPLY, L"Apply") \
  X(PRP_CANCEL, L"Cancel") \
  X(PRP_LOCKED_NOTE, L"The account is locked by failed logon attempts") \
  X(PRJ_HEAD, L"The following changes will be applied:") \
  X(PRJ_NONE, L"Nothing to change.") \
  X(PRJ_RENAME, L"account name: “%ls” → “%ls”") \
  X(PRJ_FULLNAME, L"full name: “%ls”") \
  X(PRJ_COMMENT, L"comment: “%ls”") \
  X(PRJ_PASSWORD, L"set a new password") \
  X(PRJ_GROUP_ADD, L"add to the group “%ls”") \
  X(PRJ_GROUP_DEL, L"remove from the group “%ls”") \
  X(PRJ_DISABLE, L"disable the account") \
  X(PRJ_ENABLE, L"enable the account") \
  X(PRJ_NEVER, L"the password will stop expiring") \
  X(PRJ_EXPIRES, L"the password will expire by policy again") \
  X(PRJ_UNLOCK, L"unlock the account") \
  X(PRJ_HIDE_SET, L"hide the account on the sign-in screen (UserList := 0)") \
  X(PRJ_HIDE_DEL, L"show the account on the sign-in screen (delete the UserList value)") \
  X(PRJ_HIDE_MOVE, L"move the “hidden” mark to the name “%ls”") \
  X(PRJ_CONFIRM, L"Apply to the account “%ls”?") \
  X(PRJ_RISKY, L"Warning: the account will stop being an administrator of this machine.") \
  X(PRJ_UNDO, L"Individual changes cannot be undone after applying — only set the values back manually.") \
  X(EN_NAME_EMPTY, L"The account name cannot be empty.") \
  X(EN_NAME_LONG, L"The account name is longer than 20 characters.") \
  X(EN_NAME_CHAR, L"The account name cannot contain the character “%lc”.") \
  X(EN_NAME_DOT, L"The account name cannot end with a dot.") \
  X(EN_NAME_SPACE, L"The name cannot start or end with a space.") \
  X(EN_NAME_TAKEN, L"An account or local group with this name already exists.") \
  X(EN_PWD_MISMATCH, L"The password and its confirmation do not match.") \
  X(EN_PWD_EMPTY, L"Enter the new password and its confirmation.") \
  X(EN_GROUPS, L"Failed to enumerate local groups (code %lu).") \
  X(OP_RENAME, L"Renaming") \
  X(OP_FULLNAME, L"Full name") \
  X(OP_COMMENT, L"Comment") \
  X(OP_FLAGS, L"Account properties") \
  X(OP_PASSWORD, L"Password") \
  X(OP_HIDE_SET, L"Hiding on the sign-in screen") \
  X(OP_HIDE_DEL, L"Visibility on the sign-in screen") \
  X(OP_HIDE_MOVE, L"Moving the hidden mark") \
  X(OP_GROUP_ADD, L"Adding to a group") \
  X(OP_GROUP_DEL, L"Removing from a group") \
  X(ST_OP_FAIL, L"%ls: %ls (code %lu)") \
  X(ST_PARTIAL, L"Applied partially, %d operations failed:") \
  X(ST_FAILED, L"Not applied (%d operations failed):") \
  X(ST_ALL_OK, L"Done: changes applied.") \
  X(MENU_DELETE, L"Delete the account…\tDelete") \
  X(NO_SELECTION, L"Select an account in the list first") \
  X(CTX_DETAILS, L"User events") \
  X(CTX_PROPS, L"Properties…") \
  X(CTX_DELETE, L"Delete…") \
  X(CTX_REFRESH, L"Refresh") \
  X(CTX_NEW, L"Create…") \
  X(BTN_REFRESH, L"Refresh") \
  X(BTN_NEW, L"Create") \
  X(TIP_REFRESH, L"Reload the user list (F5)") \
  X(TIP_NEW, L"Create a local account (Ins)") \
  X(DEL_CONFIRM, L"Delete the account “%ls”?\n\nOnly the account is removed — its files and profile folder stay on the disk. This cannot be undone.") \
  X(DEL_CONFIRM_RISK, L"\n\nWarning: the account belongs to the Administrators group.") \
  X(DEL_BUILT_IN, L"The built-in administrator account (RID 500) is never deleted by this program.") \
  X(DEL_SELF, L"You cannot delete the account you are currently logged in with.") \
  X(DEL_DONE, L"The account “%ls” was deleted.") \
  X(DEL_PROFILE, L" The profile folder is still on the disk: %ls") \
  X(DEL_FAIL, L"Failed to delete the account: %ls (code %lu)") \
  X(NEW_TITLE, L"New account") \
  X(NEW_CREATED, L"The account “%ls” was created.") \
  X(NEW_FAIL, L"Failed to create the account: %ls (code %lu)") \
  X(NEW_SUMMARY, L"The account “%ls” will be created with membership in: %ls.\n\nCreate it?") \
  X(NEW_GROUPS_NONE, L"no groups") \
  X(NEW_COL_PWD_RULE, L"the password policy may reject the password: minimum length, complexity, history") \
  X(SNAP_FAIL, L"Failed to launch “%ls” (code %lu): %ls") \
  X(SNAP_MISSING_HOST, L"Host program is missing: %ls\nIt is needed for the \u201c%ls\u201d button") \
  X(SNAP_MISSING, L"The snap-in “%ls” was not found in %ls.\nHome editions of Windows have no gpedit.msc or secpol.msc.") \
  X(COL_HIDDEN, L"Hidden") \
  X(COL_AUTOLOG, L"Auto logon") \
  X(TXT_YES, L"yes") \
  X(TXT_DASH, L"-") \
  X(TXT_CURRENT, L"current") \
  X(CTX_HIDE, L"Do not show on the sign-in screen") \
  X(CTX_UNHIDE, L"Show on the sign-in screen") \
  X(CTX_HIDE_N, L"Do not show on the sign-in screen (%d)") \
  X(CTX_UNHIDE_N, L"Show on the sign-in screen (%d)") \
  X(HID_NONE, L"Select accounts first") \
  X(HID_DONE, L"Done: %d accounts updated.") \
  X(HID_PART, L"Changed %d of %d, failures: %d (last code %lu).") \
  X(ONE_ONLY, L"Deletion works for one selected account only") \
  X(HID_TITLE, L"Visibility on the sign-in screen") \
  X(CTX_AL, L"Automatic logon…") \
  X(MENU_AL, L"Automatic logon…") \
  X(AL_TITLE, L"Automatic logon") \
  X(AL_STATE_OFF, L"Automatic logon is off.") \
  X(AL_STATE_ON, L"Automatic logon is on: account “%ls”%ls") \
  X(AL_OF_ME, L" (this one)") \
  X(AL_OF_OTHER, L" — not the selected account; enabling will overwrite the setting") \
  X(AL_LSA, L"\nThe password lives in an LSA secret, not in DefaultPassword: the program cannot read it and will overwrite the registry value when enabling.") \
  X(AL_PLAIN, L"For automatic logon Winlogon keeps the password in the registry IN PLAIN TEXT (Winlogon\\DefaultPassword). Anyone who can read HKLM learns it. Automatic logon does not work without a password: Windows resets AutoAdminLogon to 0 by itself.") \
  X(AL_PWD, L"Password of the account “%ls”") \
  X(AL_CHECK, L"Check password") \
  X(AL_ENABLE, L"Enable auto logon") \
  X(AL_DISABLE, L"Disable auto logon") \
  X(AL_CLOSE, L"Close") \
  X(AL_VERIFIED, L"The password is correct: the logon was verified with LogonUser.") \
  X(AL_BADPWD, L"The password is not correct: %ls (code %lu)") \
  X(AL_NOPWD, L"Enter the password first.") \
  X(AL_NEEDPWD, L"Automatic logon is not enabled without a verified password.") \
  X(AL_CONFIRM_ON, L"The password will be written to the registry in plain text. Enable automatic logon for “%ls”?") \
  X(AL_ON_DONE, L"Automatic logon is enabled for “%ls”. Check it after the next reboot.") \
  X(AL_OFF_DONE, L"Automatic logon is disabled, the password was removed from the registry.") \
  X(AL_FAIL, L"Failed to change the automatic logon settings (code %lu): %ls") \
  X(AL_READFAIL, L"Cannot read Winlogon\\AutoAdminLogon — run the program as administrator.") \
  X(DET_F_ACCT, L"account changes") \
  X(EV_CREATED, L"Account created") \
  X(EV_ENABLED, L"Account enabled") \
  X(EV_DISABLED, L"Account disabled") \
  X(EV_DELETED, L"Account deleted") \
  X(EV_PWDSELF, L"Attempt to change the password") \
  X(EV_PWDRESET, L"Password reset by an administrator") \
  X(EV_CHANGED, L"Account changed") \
  X(EV_LOCKED, L"Account locked out") \
  X(EV_UNLOCKED, L"Lockout cleared") \
  X(EV_RENAMED, L"Account renamed") \
  X(ACCT_FROM_TO, L"“%ls” → “%ls”") \
  X(ACCT_ATTRS, L"attributes: %ls") \
  X(ACCT_PWDSET, L"Password changed: %ls") \
  X(ACCT_PWDNEVER, L"The password has not changed since the account was created") \
  X(ACCT_HOWMANY, L"Change events: %d") \
  X(ACCT_NOAUDIT, L"No account management events: the “User Account Management” audit subcategory may be off, or the log was cleared.") \
  X(ACCT_LOCALNOTE, L"For local accounts event 4738 shows current values in unchanged attributes rather than “-”: look at the values, not at the presence of a line.") \
  X(FAIL_TITLE, L"Logon failure codes (4625)") \
  X(FAIL_INTRO, L"Event 4625 keeps the reason in the Status and Sub Status fields — those are NTSTATUS codes. Here are the ones seen with local accounts:") \
  X(FR_6A, L"wrong password") \
  X(FRA_6A, L"the account exists, the password does not match; many different names with this code means guessing — check the IP and the process") \
  X(FR_6D, L"logon failure: bad user name or password") \
  X(FRA_6D, L"the generic code when the reason is not specified; usually a typo in the name or the password") \
  X(FR_64, L"no such account") \
  X(FRA_64, L"the name is not in the SAM: a typo, a deleted account or another domain; a burst of different names is enumeration") \
  X(FR_65, L"the account exists, the password is wrong") \
  X(FRA_65, L"the name is right, the password is not — a plain wrong password on a local account") \
  X(FR_234, L"the account is locked out") \
  X(FRA_234, L"the lockout policy fired; look for 4740 (who locked it) and 4767 (when it was cleared) — a service or a device with the old password is the usual cause") \
  X(FR_72, L"the account is disabled") \
  X(FRA_72, L"the UF_ACCOUNTDISABLE flag is set; logon is impossible until the account is enabled") \
  X(FR_71, L"the password has expired") \
  X(FRA_71, L"the password must be changed; for a service account set “password never expires”") \
  X(FR_6F, L"logon outside the allowed hours") \
  X(FRA_6F, L"the account has a logon hours restriction") \
  X(FR_70, L"this computer is not in the allowed list") \
  X(FRA_70, L"the account has a workstation list; logon from other machines is denied") \
  X(FR_6E, L"account restriction") \
  X(FRA_6E, L"the generic restriction code: hours, workstations, account expiry; Sub Status is more precise") \
  X(FR_193, L"the account has expired") \
  X(FRA_193, L"the account has an end date (Account Expires) — extend it or delete the account") \
  X(FR_224, L"the password must be changed at next logon") \
  X(FRA_224, L"normally right after creation or an administrator reset; change the password interactively") \
  X(FR_15B, L"this logon type is not granted to the account") \
  X(FRA_15B, L"for example, RDP or logon as a service right is not granted — fix it in user rights assignment") \
  X(FR_5E, L"no domain controller is available") \
  X(FRA_5E, L"for a domain account the DC does not answer; on a local machine the domain part is usually wrong") \
  X(MENU_LANG, L"Language") \
  X(LANG_AUTO, L"Auto (by system language)") \
  X(LANG_RU, L"Русский") \
  X(LANG_EN, L"English") \
  X(LANG_SET, L"Language: %ls") \
  X(LANG_RESTART, L"The language applies after a restart. Restart the program now?") \
  X(LANG_RESTART_NO, L"Restart failed: %ls (code %lu). Close the program and open it again.") \
  X(LANG_TIP_AUTO, L"Russian is chosen when the system language is Russian; everything else falls back to English") \
  X(TIP_GPEDIT, L"Local Group Policy Editor (gpedit.msc)") \
  X(TIP_COMPMGMT, L"Computer Management — local users and groups, disks, services (compmgmt.msc)") \
  X(TIP_SECPOL, L"Local Security Policy — passwords, lockout, auditing (secpol.msc)") \
  X(TIP_SYSDM, L"System Properties — computer name, remote desktop, environment variables (sysdm.cpl)") \
  X(TIP_APPWIZ, L"Programs and Features — install and uninstall software (appwiz.cpl)") \
  X(TIP_NCPA, L"Network Connections — adapters and their settings (ncpa.cpl)") \
  X(TIP_FORCE_EN, L"Windows snap-ins will start with an English interface. Method 1: for 10 seconds after the launch the user language in HKCU\\Control Panel\\Desktop\\PreferredUILanguages is switched to en-US (then restored), so new processes — including a separate Explorer, rundll32 and mmc — start in English. Method 2: a hook that calls SetProcessPreferredUILanguages=en-US is injected into the snap-in process. The method is chosen by [ui] force_en_mode (1, 2 or 3 = both, the default). en-US language resources must be installed. Built-in group names inside this program are also shown in English (Администраторы -> Administrators), but changes go out under the real names.") \
  X(SNAP_EN_RES, L"No English resources for %ls found in %ls — the snap-in will open in the system language") \
  X(SNAP_EN_OK, L"%ls: English user interface applied") \
  X(SNAP_EN_FAIL, L"Force EN did not apply (stage %ls, code %lu) — the snap-in opened in the system language") \
  X(CTX_ST_DISABLED, L"Account is disabled") \
  X(CTX_ST_NEVER, L"Password never expires") \
  X(CTX_ST_LOCKED, L"Account is locked out") \
  X(TIP_WF, L"Windows Firewall with Advanced Security (wf.msc)") \
  X(TIP_CP, L"Control Panel opened as the full item list, without Category view") \
  X(TIP_ASTART, L"Startup folder of the current user — shortcuts that run at sign-in") \
  X(TIP_ASTART_ALL, L"Common startup folder — shortcuts for every account on the machine") \
  X(SNAP_STARTUP_FAIL, L"Cannot find the startup folder (%ls) — check the Explorer\\Shell Folders registry key") \
  X(FL_DIAG_TITLE, L"Force EN: English snap-in user interface is unavailable") \
  X(FL_WHY_LANG, L"en-US is not installed as a Windows language pack — it is missing from the machine MUI language list. There is nothing to fill an English interface with: the .exe files keep English strings, while localization is loaded from .mui files.") \
  X(FL_WHY_FOLDER, L"Language resources folder is missing: %ls") \
  X(FL_WHY_MUI, L"No English translation of the host module: %ls") \
  X(FL_INJECT, L"The hook did not apply the language in the child process: stage %ls, code %lu (%ls)") \
  X(FL_NOTE, L"Built-in group names inside this program are still shown in English — that works without a language pack.") \
  X(FL_TECH, L"We are: %d-bit, target: %d-bit\r\nHost: %ls\r\nHook: %ls") \
  X(CTX_CMDAS, L"CMD as this user…") \
  X(CMD_TITLE, L"CMD as user") \
  X(CMD_ONE, L"Select a single account") \
  X(CMD_PWD, L"Password of %ls:") \
  X(CMD_SAVED_YES, L"A password is saved for this account. Leave the field empty to use it, or type another one.") \
  X(CMD_SAVED_NO, L"No saved password — type it in.") \
  X(CMD_HINT, L"A saved password is kept in winuser-auditor.ini in encrypted form (DPAPI): it can be decrypted only under your Windows account and only on this computer. A hash will not do — signing in needs the password itself.") \
  X(CMD_REMEMBER, L"Remember the password") \
  X(CMD_RUN, L"Run") \
  X(CMD_FORGET, L"Delete password") \
  X(CMD_CANCEL, L"Cancel") \
  X(CMD_NOPWD, L"Enter the password.") \
  X(CMD_FAIL, L"Cannot start CMD: %ls (code %lu)") \
  X(CMD_STARTED, L"CMD started as %ls") \
  X(CMD_FORGOT, L"The saved password has been deleted.") \
  X(CMD_SAVEFAIL, L"CMD was started, but the password could not be saved (code %lu)") \
  X(CMD_LOADFAIL, L"Cannot decrypt the saved password (code %lu) — type the password again.") \
  X(SNAP_DIED, L"%ls: the process exited right after start (code 0x%08lX), no window.\r\nHost: %ls\r\nClear Force EN and try again; if the snap-in opens that way, the language hook is the cause.") \
  X(SNAP_REG_FAIL, L"Cannot temporarily override the user language in HKCU (code %lu) — the snap-in may open in the system language") \
  X(BTN_RESTORE_LANG, L"Restore language") \
  X(TIP_CMD, L"Command prompt as administrator. With Force EN the user language in HKCU is held at en-US while this window is open, so the tools inside (ipconfig, netsh, sc ...) print English text. The language is restored when the CMD window is closed, when the program exits, with the Restore language button and, if the program ended abnormally, at the next Windows sign-in (RunOnce). While the window is open, other programs the user starts also start in English.") \
  X(TIP_RESTORE_LANG, L"Restore the user's previous UI language right now (HKCU\\Control Panel\\Desktop\\PreferredUILanguages) and remove the RunOnce entry. Open CMD windows stay, but new commands in them use the system language again.") \
  X(CMD_EN_STARTED, L"CMD started: en-US is held while the window is open") \
  X(CMD_PLAIN_STARTED, L"CMD started") \
  X(LANG_RESTORED, L"The user language has been restored") \
  X(LANG_NOTHING, L"The language is not overridden — nothing to restore")

#endif
