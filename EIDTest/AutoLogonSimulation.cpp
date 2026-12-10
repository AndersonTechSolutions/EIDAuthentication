#include <algorithm>
#include <cstdarg>
#include <cwchar>
#include <set>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <memory>
#include <string>
#include <vector>
using DWORD = unsigned long;
using LONG = long;
LONG InterlockedExchange(LONG* target, LONG value) { const LONG old = *target; *target = value; return old; }
using BOOL = bool;
using HRESULT = long;
using LPCTSTR = const wchar_t*;
using USHORT = unsigned short;
#define __in
#define __in_opt
constexpr bool TRUE = true, FALSE = false;
constexpr int Reading = 0, EndReading = 1, CPUS_LOGON = 2, CPUS_UNLOCK_WORKSTATION = 3;
constexpr int AutoLogonOnCardInsert = 0, scforceoption = 1, WINEVENT_LEVEL_INFO = 0, S_OK = 0;
constexpr HRESULT E_INVALIDARG = -1;
constexpr int WINEVENT_LEVEL_WARNING = 1;
constexpr int IID_ICredentialProviderCredential = 1;
bool SUCCEEDED(HRESULT hr) { return hr >= 0; }
struct ICredentialProviderCredential {};
constexpr DWORD CREDENTIAL_PROVIDER_NO_DEFAULT = -1;
enum EID_CREDENTIAL_PROVIDER_READER_STATE { EIDCPRSConnectingAtStartup, EIDCPRSConnecting, EIDCPRSDisconnected };
bool GetPolicyValue(int policy) { return policy == AutoLogonOnCardInsert; }
std::wstring trace;
void EIDCardLibraryTrace(int, const wchar_t* format, ...) {
    std::wstring portableFormat(format);
    const auto stringFormat = portableFormat.find(L"%s");
    if (stringFormat != std::wstring::npos) portableFormat.insert(stringFormat + 1, L"l");
    wchar_t message[256];
    va_list args;
    va_start(args, format);
    std::vswprintf(message, 256, portableFormat.c_str(), args);
    va_end(args);
    trace = message;
}
void Sleep(int) {}
struct CredentialEvents {
    std::function<void()> onChanged;
    void CredentialsChanged(int) { onChanged(); }
};
struct MessageCredential {
    HRESULT QueryInterface(int, void**) { return E_INVALIDARG; }
    void SetStatus(int) {}
    void IncreaseSmartCardCount() {}
    void DecreaseSmartCardCount() {}
};
struct CContainer {
    std::wstring reader;
    bool IsOnReader(LPCTSTR name) { return reader == name; }
};
struct CEIDCredential : ICredentialProviderCredential {
    CContainer container;
    bool hasPin;
    CEIDCredential(LPCTSTR reader, bool pin) : container{reader}, hasPin(pin) {}
    LONG _lAutoLogonAuthorized = 0;
    void AuthorizeAutoLogon();
    void AddRef() {}
    void Release() {}
    HRESULT QueryInterface(int, void** out) {
        *out = static_cast<ICredentialProviderCredential*>(this);
        return S_OK;
    }
    CContainer* GetContainer() { return &container; }
    bool HasAutoLogonPin() { return hasPin; }
};
struct CredentialList {
    std::vector<std::unique_ptr<CEIDCredential>> storage;
    std::vector<CEIDCredential*> credentials;
    void Lock() {}
    void Unlock() {}
    bool ConnectNotification(LPCTSTR reader, LPCTSTR card, USHORT, BOOL = FALSE) {
        if (std::wcscmp(card, L"failed") == 0) return false;
        storage.push_back(std::make_unique<CEIDCredential>(reader, std::wcscmp(card, L"no-pin") != 0));
        credentials.push_back(storage.back().get());
        return true;
    }
    void DisconnectNotification(LPCTSTR reader) {
        credentials.erase(std::remove_if(credentials.begin(), credentials.end(),
            [reader](auto* credential) { return credential->GetContainer()->IsOnReader(reader); }),
            credentials.end());
    }
    bool HasContainerHolder() { return !credentials.empty(); }
    DWORD ContainerHolderCount() { return credentials.size(); }
    CEIDCredential* GetContainerHolderAt(DWORD index) {
        return index < credentials.size() ? credentials[index] : nullptr;
    }
};
struct CEIDProvider {
    void Callback(EID_CREDENTIAL_PROVIDER_READER_STATE, LPCTSTR, LPCTSTR, USHORT);
    HRESULT GetCredentialCount(DWORD*, DWORD*, BOOL*);
    HRESULT GetCredentialAt(DWORD, ICredentialProviderCredential**);
    CEIDCredential* _pAutoLogonCredential = nullptr;
    CredentialList _CredentialList;
    MessageCredential* _pMessageCredential = nullptr;
    CredentialEvents* _pcpe = nullptr;
    int _upAdviseContext = 0;
    int _cpus = CPUS_UNLOCK_WORKSTATION;
    bool _fDontShowAnything = false;
    std::set<std::wstring> _AutoLogonPendingReaders;
};

constexpr int EidTileLogon = 0, EidTileEnroll = 1;
using PWSTR = wchar_t*;
unsigned pinReads = 0;
bool EIDGetAutoLogonPin(DWORD, PWSTR* result) {
    static wchar_t fixture[] = L"fixture";
    ++pinReads;
    *result = fixture;
    return true;
}

#include "autologon-provider.inc"

void ExpectEnumeration(CEIDProvider& provider, DWORD expectedCount, BOOL expectedSubmit,
                       const wchar_t* reason, const char* test) {
    DWORD count, selected;
    BOOL submit;
    trace.clear();
    provider.GetCredentialCount(&count, &selected, &submit);
    const DWORD expectedDefault = expectedCount == 1 && provider._CredentialList.HasContainerHolder()
        ? 0 : CREDENTIAL_PROVIDER_NO_DEFAULT;
    if (count != expectedCount || selected != expectedDefault || submit != expectedSubmit ||
        trace.find(reason) == std::wstring::npos) {
        std::fprintf(stderr, "FAIL %s: count=%lu, submitted=%d, trace=%ls\n",
                     test, count, submit, trace.c_str());
        std::exit(1);
    }
    std::printf("PASS %s\n", test);
}

int main() {
    CEIDProvider exchange;
    exchange.Callback(EIDCPRSConnecting, L"ICC", L"card", 1);
    ExpectEnumeration(exchange, 1, true, L"submitted", "original tile is approved");
    auto& approved = *exchange._CredentialList.GetContainerHolderAt(0);
    CEIDProvider startupPin;
    startupPin.Callback(EIDCPRSConnectingAtStartup, L"PICC", L"card", 1);
    ExpectEnumeration(startupPin, 1, false, L"not armed", "startup tile is not authorized");
    auto& startupTile = *startupPin._CredentialList.GetContainerHolderAt(0);
    if (UseStoredPinForTest(startupTile, nullptr) ||
        !UseStoredPinForTest(approved, nullptr) || UseStoredPinForTest(approved, nullptr) ||
        pinReads != 1) {
        std::fputs("FAIL saved PIN must be read once for the authorized tile only\n", stderr);
        return 1;
    }
    std::puts("PASS saved PIN is read once for the authorized tile only");
    CEIDProvider typedPin;
    typedPin.Callback(EIDCPRSConnecting, L"ICC", L"card", 1);
    ExpectEnumeration(typedPin, 1, true, L"submitted", "manual PIN fixture has an outstanding grant");
    auto& typedTile = *typedPin._CredentialList.GetContainerHolderAt(0);
    wchar_t manualPin[] = L"typed";
    if (UseStoredPinForTest(typedTile, manualPin) || UseStoredPinForTest(typedTile, nullptr) || pinReads != 1) {
        std::fputs("FAIL typed PIN submission must consume the saved-PIN grant without using it\n", stderr);
        return 1;
    }
    std::puts("PASS typed PIN submission consumes the grant without reading the saved PIN");
    ICredentialProviderCredential* tile = nullptr;
    if (!SUCCEEDED(exchange.GetCredentialAt(0, &tile)) ||
        tile != exchange._CredentialList.GetContainerHolderAt(0)) {
        std::fputs("FAIL stable enumeration must return the approved tile\n", stderr);
        return 1;
    }
    exchange.Callback(EIDCPRSDisconnected, L"ICC", nullptr, 0);
    exchange.Callback(EIDCPRSConnecting, L"PICC", L"card", 2);
    if (SUCCEEDED(exchange.GetCredentialAt(0, &tile))) {
        std::fputs("FAIL stale enumeration must reject the replacement tile\n", stderr);
        return 1;
    }
    ExpectEnumeration(exchange, 1, true, L"submitted", "replacement gets its own decision");
    if (!SUCCEEDED(exchange.GetCredentialAt(0, &tile)) ||
        tile != exchange._CredentialList.GetContainerHolderAt(0)) {
        std::fputs("FAIL fresh enumeration must return the replacement tile\n", stderr);
        return 1;
    }
    ExpectEnumeration(exchange, 1, false, L"not armed", "replacement can submit only once");

    CEIDProvider dual;
    dual.Callback(EIDCPRSConnecting, L"ICC", L"card", 1);
    dual.Callback(EIDCPRSConnecting, L"PICC", L"failed", 2);
    dual.Callback(EIDCPRSDisconnected, L"PICC", nullptr, 0);
    ExpectEnumeration(dual, 1, true, L"submitted", "failed PICC connect and removal preserve ICC insertion");
    ExpectEnumeration(dual, 1, false, L"not armed", "ICC insertion is submitted once");
    dual.Callback(EIDCPRSConnecting, L"PICC", L"card", 3);
    dual.Callback(EIDCPRSDisconnected, L"PICC", nullptr, 0);
    ExpectEnumeration(dual, 1, false, L"not armed", "PICC activity cannot re-arm the submitted ICC insertion");

    CEIDProvider twoCards;
    twoCards.Callback(EIDCPRSConnecting, L"ICC", L"card", 1);
    twoCards.Callback(EIDCPRSConnecting, L"PICC", L"card", 2);
    ExpectEnumeration(twoCards, 2, false, L"2 credentials", "two credentials prevent auto logon");
    twoCards.Callback(EIDCPRSDisconnected, L"PICC", nullptr, 0);
    ExpectEnumeration(twoCards, 1, true, L"submitted", "removing a second credential preserves ICC insertion");

    CEIDProvider removed;
    removed.Callback(EIDCPRSConnectingAtStartup, L"PICC", L"card", 1);
    removed.Callback(EIDCPRSConnecting, L"ICC", L"card", 2);
    removed.Callback(EIDCPRSDisconnected, L"ICC", nullptr, 0);
    ExpectEnumeration(removed, 1, false, L"not armed", "ICC removal cannot submit the startup PICC credential");

    CEIDProvider removalNotification;
    removalNotification.Callback(EIDCPRSConnecting, L"ICC", L"card", 1);
    CredentialEvents events{[&] {
        DWORD count, selected;
        BOOL submit;
        removalNotification.GetCredentialCount(&count, &selected, &submit);
        if (submit) {
            std::fputs("FAIL enumeration during removal submitted the removed credential\n", stderr);
            std::exit(1);
        }
    }};
    removalNotification._pcpe = &events;
    removalNotification.Callback(EIDCPRSDisconnected, L"ICC", nullptr, 0);
    std::puts("PASS enumeration during removal cannot submit the removed credential");

    CEIDProvider startup;
    startup.Callback(EIDCPRSConnectingAtStartup, L"ICC", L"card", 1);
    ExpectEnumeration(startup, 1, false, L"not armed", "card present at lock cannot auto-unlock");
    startup.Callback(EIDCPRSConnecting, L"PICC", L"failed", 2);
    ExpectEnumeration(startup, 1, false, L"not armed", "failed PICC connect cannot arm the startup credential");

    CEIDProvider noPin;
    noPin.Callback(EIDCPRSConnecting, L"ICC", L"no-pin", 1);
    ExpectEnumeration(noPin, 1, false, L"no PIN stored", "an insertion without a stored PIN is traced");

    CEIDProvider scenario;
    scenario._cpus = 0;
    scenario.Callback(EIDCPRSConnecting, L"ICC", L"card", 1);
    ExpectEnumeration(scenario, 1, false, L"scenario", "an unsupported usage scenario is traced");
}
