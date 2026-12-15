#include "apply.h"
#include <lm.h>
#include <sddl.h>
#include <cstdio>

// сверяем копии флагов из patch.h с заголовком платформы
static_assert(UF_ACCOUNTDISABLE_ == UF_ACCOUNTDISABLE, "UF_ACCOUNTDISABLE разошёлся с lm.h");
static_assert(UF_DONT_EXPIRE_PASSWD_ == UF_DONT_EXPIRE_PASSWD, "UF_DONT_EXPIRE_PASSWD разошёлся с lm.h");
static_assert(UF_LOCKOUT_ == UF_LOCKOUT, "UF_LOCKOUT разошёлся с lm.h");

// USER_INFO_0/1007/1011/1008/1003 и LOCALGROUP_MEMBERS_INFO_0 содержат по одному полю,
// поэтому такой layout совпадает с заголовком независимо от имён членов в разных SDK.
struct OneStr { LPWSTR v; };
struct OneDword { DWORD v; };
struct OneSid { PSID sid; };

static NET_API_STATUS SetUserStr(LPCWSTR user, DWORD level, std::wstring& val) {
    OneStr s = { const_cast<LPWSTR>(val.c_str()) };
    return NetUserSetInfo(nullptr, user, level, reinterpret_cast<LPBYTE>(&s), nullptr);
}

static bool ChangeGroupMembership(const std::wstring& sid, const std::wstring& group, bool add, DWORD& err) {
    PSID psid = nullptr;
    if (!ConvertStringSidToSidW(sid.c_str(), &psid) || !psid) { err = GetLastError(); return false; }
    OneSid m; m.sid = psid;
    NET_API_STATUS st = add
        ? NetLocalGroupAddMembers(nullptr, group.c_str(), 0, reinterpret_cast<LPBYTE>(&m), 1)
        : NetLocalGroupDelMembers(nullptr, group.c_str(), 0, reinterpret_cast<LPBYTE>(&m), 1);
    LocalFree(psid);
    err = st;
    return st == NERR_Success;
}

bool ApplyPatch(const std::wstring& account, const std::wstring& sid, const Patch& p, std::vector<OpError>& errs) {
    for (size_t i = 0; i < p.size(); ++i) {
        const PatchItem& it = p[i];
        DWORD err = 0;
        bool ok = true;
        std::wstring val = it.value;          // c_str() нужен живый буфер на время вызова
        switch (it.op) {
        case OP_RENAME:   err = SetUserStr(account.c_str(), 0, val);    ok = err == NERR_Success; break;
        case OP_FULLNAME: err = SetUserStr(account.c_str(), 1011, val); ok = err == NERR_Success; break;
        case OP_COMMENT:  err = SetUserStr(account.c_str(), 1007, val); ok = err == NERR_Success; break;
        case OP_PASSWORD: err = SetUserStr(account.c_str(), 1003, val); ok = err == NERR_Success; break;
        case OP_FLAGS: {
            OneDword s = { it.flags };
            err = NetUserSetInfo(nullptr, account.c_str(), 1008, reinterpret_cast<LPBYTE>(&s), nullptr);
            ok = err == NERR_Success;
            break;
        }
        case OP_GROUP_ADD:
        case OP_GROUP_DEL:
            if (sid.empty()) { err = ERROR_NONE_MAPPED; ok = false; break; }
            ok = ChangeGroupMembership(sid, it.group, it.op == OP_GROUP_ADD, err);
            break;
        }
        if (!ok) {
            OpError e; e.op = it.op; e.code = err; e.group = it.group;
            errs.push_back(e);
            if (it.op == OP_RENAME) break;    // имени больше нет — дальше идти бессмысленно
        }
    }
    return errs.empty();
}

bool LoadLocalGroups(std::vector<std::wstring>& out, DWORD& err) {
    out.clear();
    DWORD_PTR resume = 0;              // resumehandle — PDWORD_PTR, на x64 это 64 бита
    NET_API_STATUS st;
    do {
        LPBYTE buf = nullptr;
        DWORD read = 0, total = 0;
        st = NetLocalGroupEnum(nullptr, 0, &buf, MAX_PREFERRED_LENGTH, &read, &total, &resume);
        if (st != NERR_Success && st != ERROR_MORE_DATA) {
            err = st;
            if (buf) NetApiBufferFree(buf);
            return false;
        }
        LOCALGROUP_INFO_0* p = reinterpret_cast<LOCALGROUP_INFO_0*>(buf);
        for (DWORD i = 0; i < read; ++i)
            if (p[i].lgrpi0_name) out.push_back(p[i].lgrpi0_name);
        if (buf) NetApiBufferFree(buf);
    } while (st == ERROR_MORE_DATA);
    err = 0;
    return true;
}

std::wstring NetErrText(DWORD code) {
    wchar_t buf[512] = L"";
    DWORD n = 0;
    HMODULE netmsg = LoadLibraryExW(L"netmsg.dll", nullptr, DONT_RESOLVE_DLL_REFERENCES);
    if (netmsg) {
        n = FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS,
                           netmsg, code, 0, buf, 512, nullptr);
        FreeLibrary(netmsg);
    }
    if (!n)
        n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                           nullptr, code, 0, buf, 512, nullptr);
    while (n && (buf[n - 1] == L'\r' || buf[n - 1] == L'\n' || buf[n - 1] == L' ')) buf[--n] = L'\0';
    if (!n) swprintf(buf, 512, L"код %lu", (unsigned long)code);
    return buf;
}
