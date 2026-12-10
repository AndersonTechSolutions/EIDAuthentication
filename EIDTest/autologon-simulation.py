from pathlib import Path
import subprocess
import tempfile

source = Path("EIDCredentialProvider/CEIDProvider.cpp").read_text()
callback = source[source.index("void CEIDProvider::Callback("):source.index("HRESULT CEIDProvider::Initialize()")]
count = source[source.index("HRESULT CEIDProvider::GetCredentialCount("):source.index("// Returns the credential at the index specified")]
fixture = r"""
#include <cwchar>
#include <cstdio>
#include <string>
#include <vector>
using DWORD = unsigned long;
using LONG = long;
using BOOL = bool;
using HRESULT = long;
using LPCTSTR = const wchar_t*;
using USHORT = unsigned short;
#define __in
#define __in_opt
constexpr bool TRUE = true, FALSE = false;
constexpr int Reading = 0, EndReading = 1, CPUS_LOGON = 2, CPUS_UNLOCK_WORKSTATION = 3;
constexpr int AutoLogonOnCardInsert = 0, scforceoption = 1, WINEVENT_LEVEL_INFO = 0, S_OK = 0;
constexpr DWORD CREDENTIAL_PROVIDER_NO_DEFAULT = -1;
enum EID_CREDENTIAL_PROVIDER_READER_STATE { EIDCPRSConnectingAtStartup, EIDCPRSConnecting, EIDCPRSDisconnected };
bool GetPolicyValue(int policy) { return policy == AutoLogonOnCardInsert; }
void EIDCardLibraryTrace(int, const wchar_t*, ...) {}
void Sleep(int) {}
long InterlockedExchange(volatile LONG* value, LONG replacement) {
    const auto old = *value;
    *value = replacement;
    return old;
}
struct CredentialEvents { void CredentialsChanged(int) {} };
struct MessageCredential {
    void SetStatus(int) {}
    void IncreaseSmartCardCount() {}
    void DecreaseSmartCardCount() {}
};
struct CEIDCredential { bool HasAutoLogonPin() { return true; } };
struct CredentialList {
    std::vector<std::wstring> readers;
    CEIDCredential credential;
    void Lock() {}
    void Unlock() {}
    bool ConnectNotification(LPCTSTR reader, LPCTSTR card, USHORT) {
        if (std::wcscmp(card, L"failed") == 0) return false;
        readers.emplace_back(reader);
        return true;
    }
    void DisconnectNotification(LPCTSTR reader) {
        for (auto it = readers.begin(); it != readers.end(); ++it) {
            if (*it == reader) { readers.erase(it); break; }
        }
    }
    bool HasContainerHolder() { return !readers.empty(); }
    DWORD ContainerHolderCount() { return readers.size(); }
    CEIDCredential* GetContainerHolderAt(DWORD index) {
        return index < readers.size() ? &credential : nullptr;
    }
};
struct CEIDProvider {
    void Callback(EID_CREDENTIAL_PROVIDER_READER_STATE, LPCTSTR, LPCTSTR, USHORT);
    HRESULT GetCredentialCount(DWORD*, DWORD*, BOOL*);
    CredentialList _CredentialList;
    MessageCredential* _pMessageCredential = nullptr;
    CredentialEvents* _pcpe = nullptr;
    int _upAdviseContext = 0;
    int _cpus = CPUS_UNLOCK_WORKSTATION;
    bool _fDontShowAnything = false;
    LONG _lAutoLogonArmed = 0;
};
"""

main = r"""
int main() {
    CEIDProvider provider;
    provider.Callback(EIDCPRSConnecting, L"ICC", L"card", 1);
    provider.Callback(EIDCPRSConnecting, L"PICC", L"failed", 2);
    provider.Callback(EIDCPRSDisconnected, L"PICC", nullptr, 0);
    DWORD count, selected;
    BOOL submit;
    provider.GetCredentialCount(&count, &selected, &submit);
    if (count != 1 || selected != 0 || !submit) {
        std::fprintf(stderr, "ICC remains the sole credential after PICC removal: expected auto logon, got %s\n",
                     submit ? "submitted" : "manual PIN");
        return 1;
    }
    std::puts("ICC auto logon submitted after PICC removal");
}
"""
with tempfile.TemporaryDirectory() as temp:
    cpp = Path(temp) / "repro.cpp"
    binary = cpp.with_suffix("")
    cpp.write_text(fixture + callback + count + main)
    subprocess.run(["g++", "-std=c++17", str(cpp), "-o", str(binary)], check=True)
    raise SystemExit(subprocess.run([str(binary)]).returncode)
