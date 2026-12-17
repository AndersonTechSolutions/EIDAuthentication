#include <algorithm>
#include <cstdarg>
#include <cwchar>
#include <cstring>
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
using BYTE = unsigned char;
using WCHAR = wchar_t;
using HANDLE = void*;
using VOID = void;
using NTSTATUS = long;
using PWSTR = wchar_t*;
using PCWSTR = const wchar_t*;
using PTSTR = wchar_t*;
using ULONG = unsigned long;
using CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE = int;
using CREDENTIAL_PROVIDER_USAGE_SCENARIO = int;
struct CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION {
    unsigned char* rgbSerialization;
    DWORD cbSerialization, ulAuthenticationPackage, clsidCredentialProvider;
};
struct KERB_INTERACTIVE_UNLOCK_LOGON {};

using CREDENTIAL_PROVIDER_STATUS_ICON = int;
using PCCERT_CONTEXT = const void*;
constexpr DWORD ERROR_SUCCESS = 0, ERROR_FILE_NOT_FOUND = 2, ERROR_INVALID_DATA = 13, ERROR_NOT_FOUND = 1168;
constexpr DWORD SCARD_W_WRONG_CHV = 100, SCARD_W_CHV_BLOCKED = 101;
constexpr DWORD NTE_BAD_KEYSET_PARAM = 110, NTE_BAD_PUBLIC_KEY = 111, NTE_BAD_KEYSET = 112;
constexpr int STATUS_SMARTCARD_WRONG_PIN = -3, STATUS_SMARTCARD_CARD_BLOCKED = -4;
constexpr int STATUS_SMARTCARD_NO_KEYSET = -5, STATUS_SMARTCARD_IO_ERROR = -6;
constexpr int MAX_COMPUTERNAME_LENGTH = 15, CLSID_CEIDProvider = 1, E_FAIL = -1;
constexpr int CPGSR_NO_CREDENTIAL_NOT_FINISHED = 1, CPGSR_NO_CREDENTIAL_FINISHED = 2;
constexpr int CPGSR_RETURN_CREDENTIAL_FINISHED = 3, CPSI_WARNING = 1;

constexpr NTSTATUS STATUS_SUCCESS = 0, STATUS_WRONG_PASSWORD = -1, STATUS_LOGON_FAILURE = -2;
constexpr int EVENTLOG_WARNING_TYPE = 1, EVENTLOG_INFORMATION_TYPE = 2;
constexpr int EID_EVENT_CARD_ENROLLED = 1, EID_EVENT_PASSWORD_UPDATED = 2, EID_EVENT_PIN_FORGOTTEN = 3;
constexpr int EID_EVENT_PIN_LEARNT = 4;
constexpr int SFI_PIN = 0, SFI_ACCOUNT = 1, SFI_PASSWORD = 2;
constexpr int AT_KEYEXCHANGE = 1;
#define __inout
#define HRESULT_FROM_NT(status) (status)
#define HRESULT_FROM_WIN32(code) (-static_cast<HRESULT>(code))
#define ARRAYSIZE(array) (sizeof(array) / sizeof(*(array)))
#undef __try
#define __try do
#define __leave break
#define __finally while (false);
bool FAILED(HRESULT hr) { return !SUCCEEDED(hr); }
struct EIDCardLocation {};
struct CContainer {
    std::wstring reader;
    bool IsOnReader(LPCTSTR name) { return reader == name; }
    const wchar_t* GetUserNameW() const { return L"fixture card"; }
    PCCERT_CONTEXT GetCertificate() { return this; }
    EIDCardLocation GetCardLocation() { return {}; }
    int GetKeySpec() { return AT_KEYEXCHANGE; }
    void TriggerRemovePolicy() {}
};
struct CEIDCredential;
struct TileEvents {
    void SetFieldString(CEIDCredential*, int, const wchar_t*);
};
struct CEIDCredential : ICredentialProviderCredential {
    CContainer container;
    bool hasPin;
    CEIDCredential(LPCTSTR reader, bool pin) : container{reader}, hasPin(pin) {}
    LONG _lAutoLogonAuthorized = 0;
    void AuthorizeAutoLogon();
    enum EID_TILE_MODE { EidTileLogon, EidTileEnroll, EidTileStalePassword };
    EID_TILE_MODE _eMode = EidTileLogon;
    DWORD _dwRid = 0;
    DWORD _dwAttemptRid = 0;
    BOOL _fAttemptVersioned = false;
    BOOL _fAttemptNeedsActivation = false;
    BYTE _rgbAttemptRevision[16] = {};
    BOOL _fAutoLogonPinUsed = false;
    BOOL _fPasswordFromCard = false;
    PWSTR _szPendingAccount = nullptr;
    PWSTR _szPendingPassword = nullptr;
    PWSTR _szPendingPin = nullptr;
    CContainer* _pContainer = &container;
    TileEvents* _pCredProvCredentialEvents = nullptr;
    int _cpus = CPUS_LOGON;
    DWORD _dwFlags = 0;
    PWSTR _rgFieldStrings[3] = {};
    HRESULT GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE*,
                             CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*, PWSTR*,
                             CREDENTIAL_PROVIDER_STATUS_ICON*);
    void SetMode(EID_TILE_MODE mode) { _eMode = mode; }
    VOID ClearPending();
    BOOL CaptureEnrollmentAttempt(DWORD);
    BOOL MatchesEnrollmentAttempt();
    BOOL CompletePending();
    BOOL ActivatePendingTransfer();
    HRESULT ReportResult(NTSTATUS, NTSTATUS, PWSTR*, CREDENTIAL_PROVIDER_STATUS_ICON*);
    void FormatStatus(NTSTATUS, NTSTATUS, PWSTR*, CREDENTIAL_PROVIDER_STATUS_ICON*) {}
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
unsigned pinReads = 0;
unsigned lockDepth = 0;
bool savedPinReadUnderLock = false;
bool EIDGetAutoLogonPin(DWORD, PWSTR* result) {
    ++pinReads;
    savedPinReadUnderLock = lockDepth > 0;
    *result = wcsdup(L"fixture");
    return true;
}

struct EnrollmentFixture {
    BYTE revision = 0;
    bool versioned = true;
    bool hasCredential = false;
    bool stale = false;
    unsigned writes = 0;
    bool bindingMatches = true;
    bool markerReadable = true;
    DWORD cardError = ERROR_SUCCESS;
    bool awaitingActivation = false;
    bool activated = false;
} enrollment;

DWORD lastError = ERROR_SUCCESS;

DWORD EIDLockEnrollment(HANDLE* lock) {
    *lock = &lockDepth;
    ++lockDepth;
    return ERROR_SUCCESS;
}
void EIDUnlockEnrollment(HANDLE lock) {
    if (lock) --lockDepth;
}

class EnrollmentLock {
public:
    EnrollmentLock() { EIDLockEnrollment(&lock); }
    ~EnrollmentLock() { EIDUnlockEnrollment(lock); }
    DWORD Status() const { return ERROR_SUCCESS; }
private:
    HANDLE lock;
};

BOOL EIDReadEnrollmentMarker(DWORD rid, BYTE revision[16], BOOL* versioned, BOOL* pending = nullptr) {
    if (rid != 42 || lockDepth == 0 || !enrollment.markerReadable) return false;
    *versioned = enrollment.versioned;
    if (pending) *pending = enrollment.awaitingActivation;
    std::memset(revision, 0, 16);
    revision[0] = enrollment.revision;
    return true;
}
BOOL EIDEnrollmentCertificateMatches(DWORD rid, PCCERT_CONTEXT certificate) {
    if (rid == 42 && certificate && enrollment.hasCredential && enrollment.bindingMatches) return true;
    lastError = enrollment.hasCredential ? ERROR_NOT_FOUND : ERROR_FILE_NOT_FOUND;
    return false;
}
BOOL EIDActivateEnrollment(DWORD rid, const BYTE* revision, PCWSTR pin) {
    if (rid != 42 || !pin || !*pin || lockDepth == 0 || !enrollment.awaitingActivation
        || revision[0] != enrollment.revision) return false;
    enrollment.awaitingActivation = false;
    enrollment.activated = true;
    enrollment.stale = false;
    ++enrollment.revision;
    ++enrollment.writes;
    return true;
}
DWORD GetLastError() { return lastError; }
void CertFreeCertificateContext(PCCERT_CONTEXT) {}
void EIDAuditEvent(int, int, const wchar_t*, ...) {}
void AuditLogonResult(CContainer*, int, BOOL, NTSTATUS) {}
void SecureZeroMemory(void* data, size_t size) { std::memset(data, 0, size); }
void EIDFree(void* pointer) { std::free(pointer); }
void CoTaskMemFree(void* pointer) { std::free(pointer); }
bool tileEventWasUnlocked = false;
void TileEvents::SetFieldString(CEIDCredential*, int, const wchar_t*) {
    tileEventWasUnlocked = lockDepth == 0;
}
BOOL GetComputerNameW(PWSTR computer, DWORD*) {
    std::wcscpy(computer, L"FIXTURE");
    return true;
}
PTSTR GetUsernameFromRid(DWORD rid) { return rid == 42 ? wcsdup(L"fixture user") : nullptr; }
HRESULT SHStrDupW(PCWSTR value, PWSTR* copy) { *copy = wcsdup(value); return S_OK; }
HRESULT ProtectIfNecessaryAndCopyPassword(PCWSTR password, int, DWORD, PWSTR* protectedPassword) {
    return SHStrDupW(password, protectedPassword);
}
HRESULT KerbInteractiveUnlockLogonInit(PCWSTR, PCWSTR, PCWSTR, int, KERB_INTERACTIVE_UNLOCK_LOGON*) {
    return S_OK;
}
HRESULT KerbInteractiveUnlockLogonPack(KERB_INTERACTIVE_UNLOCK_LOGON, BYTE** serialized, DWORD* size) {
    *serialized = nullptr;
    *size = 0;
    return S_OK;
}
HRESULT RetrieveNegotiateAuthPackage(ULONG* authPackage) {
    *authPackage = 1;
    return S_OK;
}
DWORD GetRidFromUsername(const wchar_t*) { return 42; }
BOOL EIDIsPasswordStale(DWORD rid) { return rid == 42 && enrollment.stale; }
void EIDSetPasswordStale(DWORD rid, BOOL stale) {
    if (rid == 42) {
        enrollment.stale = stale;
        if (enrollment.versioned) ++enrollment.revision;
        ++enrollment.writes;
    }
}
void EIDLearnUserAutoLogonPin(DWORD rid, const wchar_t*) {
    if (rid == 42) {
        ++enrollment.writes;
        if (enrollment.versioned) ++enrollment.revision;
    }
}
unsigned savedPinSeals = 0;
bool savedPinSealedUnderLock = false;
DWORD EIDProtectEnrollmentPin(DWORD rid, BOOL allowStationPin) {
    if (rid == 42 && allowStationPin) {
        ++savedPinSeals;
        savedPinSealedUnderLock = lockDepth > 0;
        if (enrollment.versioned) ++enrollment.revision;
    }
    return ERROR_SUCCESS;
}
bool savedPinForgottenUnderLock = false;
BOOL EIDForgetUserAutoLogonPin(DWORD rid) {
    savedPinForgottenUnderLock = rid == 42 && lockDepth > 0;
    return savedPinForgottenUnderLock;
}
bool passwordCheckedUnderLock = false;
struct CStoredCredentialManager {
    static CStoredCredentialManager* Instance() {
        static CStoredCredentialManager manager;
        return &manager;
    }
    bool CreateCredential(DWORD rid, PCCERT_CONTEXT, PWSTR, int, BOOL, BOOL) {
        if (rid != 42) return false;
        enrollment.hasCredential = true;
        ++enrollment.writes;
        return true;
    }
    bool CheckCardPin(PCCERT_CONTEXT, PWSTR, BOOL* presented, const EIDCardLocation*) {
        *presented = true;
        return true;
    }
    bool GetPassword(DWORD rid, PCCERT_CONTEXT, PWSTR, PWSTR* password, const EIDCardLocation*) {
        passwordCheckedUnderLock = lockDepth > 0;
        if (rid != 42 || !enrollment.hasCredential || enrollment.cardError != ERROR_SUCCESS) {
            lastError = enrollment.cardError;
            return false;
        }
        *password = wcsdup(L"fixture password");
        return true;
    }
    bool UpdateCredential(DWORD rid, PWSTR, int) {
        if (rid != 42 || !enrollment.hasCredential) return false;
        if (enrollment.versioned) ++enrollment.revision;
        ++enrollment.writes;
        return true;
    }
    bool RemoveStoredCredential(DWORD rid) {
        if (rid != 42 || !enrollment.hasCredential) return false;
        enrollment.hasCredential = false;
        ++enrollment.writes;
        return true;
    }
};

#include "autologon-provider.inc"

bool UseStoredPinForTest(CEIDCredential& tile, PWSTR pin) {
    tile._dwRid = 42;
    tile._rgFieldStrings[SFI_PIN] = pin;
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION data = {};
    CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE response;
    const unsigned previousPinReads = pinReads;
    tile.GetSerialization(&response, &data, nullptr, nullptr);
    return pinReads != previousPinReads;
}

void Expect(bool condition, const char* name) {
    if (!condition) {
        std::fprintf(stderr, "FAIL %s\n", name);
        std::exit(1);
    }
    std::printf("PASS %s\n", name);
}

void CheckEnrollmentResults() {
    CEIDCredential rejectedPassword(L"ICC", true);
    rejectedPassword._dwRid = rejectedPassword._dwAttemptRid = 42;
    rejectedPassword._fAttemptVersioned = true;
    rejectedPassword._rgbAttemptRevision[0] = 1;
    rejectedPassword._fPasswordFromCard = true;
    enrollment = {2, true, true, false, 0};
    rejectedPassword.ReportResult(STATUS_WRONG_PASSWORD, STATUS_SUCCESS, nullptr, nullptr);
    Expect(!enrollment.stale && enrollment.writes == 0,
           "an old password rejection leaves the replacement enrollment untouched");

    CEIDCredential pendingEnroll(L"ICC", true);
    pendingEnroll._eMode = CEIDCredential::EidTileEnroll;
    pendingEnroll._dwAttemptRid = 42;
    pendingEnroll._szPendingAccount = wcsdup(L"fixture user");
    pendingEnroll._szPendingPassword = wcsdup(L"fixture password");
    pendingEnroll._szPendingPin = wcsdup(L"fixture PIN");
    enrollment = {1, true, true, false, 0};
    pendingEnroll.ReportResult(STATUS_SUCCESS, STATUS_SUCCESS, nullptr, nullptr);
    Expect(enrollment.hasCredential && enrollment.writes == 0,
           "pending first sign-in leaves a concurrent protected enrollment untouched");

    CEIDCredential pendingUpdate(L"ICC", true);
    pendingUpdate._eMode = CEIDCredential::EidTileStalePassword;
    pendingUpdate._dwRid = pendingUpdate._dwAttemptRid = 42;
    pendingUpdate._fAttemptVersioned = true;
    pendingUpdate._rgbAttemptRevision[0] = 1;
    pendingUpdate._szPendingAccount = wcsdup(L"fixture user");
    pendingUpdate._szPendingPassword = wcsdup(L"fixture password");
    enrollment = {2, true, true, false, 0};
    pendingUpdate.ReportResult(STATUS_SUCCESS, STATUS_SUCCESS, nullptr, nullptr);
    Expect(enrollment.writes == 0,
           "a pending password update leaves the replacement enrollment untouched");

    CEIDCredential legacyEnroll(L"ICC", true);
    legacyEnroll._eMode = CEIDCredential::EidTileEnroll;
    legacyEnroll._szPendingAccount = wcsdup(L"fixture user");
    legacyEnroll._szPendingPassword = wcsdup(L"fixture password");
    legacyEnroll._szPendingPin = wcsdup(L"fixture PIN");
    enrollment = {0, false, false, false, 0};
    {
        EnrollmentLock lock;
        legacyEnroll.CaptureEnrollmentAttempt(42);
    }
    legacyEnroll.ReportResult(STATUS_SUCCESS, STATUS_SUCCESS, nullptr, nullptr);
    Expect(enrollment.hasCredential && legacyEnroll._eMode == CEIDCredential::EidTileLogon && lockDepth == 0,
           "a successful first sign-in still enrolls an empty legacy slot");

    CEIDCredential occupiedSlot(L"ICC", true);
    occupiedSlot._eMode = CEIDCredential::EidTileEnroll;
    occupiedSlot._szPendingAccount = wcsdup(L"fixture user");
    occupiedSlot._szPendingPassword = wcsdup(L"fixture password");
    occupiedSlot._szPendingPin = wcsdup(L"fixture PIN");
    enrollment = {0, false, true, false, 0};
    enrollment.bindingMatches = false;
    {
        EnrollmentLock lock;
        occupiedSlot.CaptureEnrollmentAttempt(42);
    }
    occupiedSlot.ReportResult(STATUS_SUCCESS, STATUS_SUCCESS, nullptr, nullptr);
    Expect(enrollment.hasCredential && enrollment.writes == 0,
           "first sign-in preserves an occupied enrollment slot");

    CEIDCredential currentUpdate(L"ICC", true);
    currentUpdate._eMode = CEIDCredential::EidTileStalePassword;
    currentUpdate._dwRid = 42;
    currentUpdate._szPendingAccount = wcsdup(L"fixture user");
    currentUpdate._szPendingPassword = wcsdup(L"fixture password");
    enrollment = {2, true, true, true, 0};
    {
        EnrollmentLock lock;
        currentUpdate.CaptureEnrollmentAttempt(42);
    }
    currentUpdate.ReportResult(STATUS_SUCCESS, STATUS_SUCCESS, nullptr, nullptr);
    Expect(!enrollment.stale && currentUpdate._eMode == CEIDCredential::EidTileLogon && lockDepth == 0,
           "a successful password update clears the stale bit on the current protected enrollment");
    Expect(savedPinSeals == 1 && savedPinSealedUnderLock,
           "successful password recovery also seals the existing PIN under the enrollment lock");
}


void CheckSerializationEnrollment() {
    CEIDCredential tile(L"ICC", true);
    tile._dwRid = 42;
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION data = {};
    CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE response;
    const unsigned previousPinReads = pinReads;

    enrollment = {1, true, true, false, 0};
    enrollment.bindingMatches = false;
    tile.AuthorizeAutoLogon();
    tile.GetSerialization(&response, &data, nullptr, nullptr);
    Expect(response == CPGSR_NO_CREDENTIAL_FINISHED && pinReads == previousPinReads && lockDepth == 0,
           "a tile for a replaced card cannot read a saved PIN");

    enrollment.bindingMatches = true;
    enrollment.markerReadable = false;
    tile.AuthorizeAutoLogon();
    Expect(FAILED(tile.GetSerialization(&response, &data, nullptr, nullptr)) &&
               pinReads == previousPinReads && lockDepth == 0,
           "an unreadable enrollment marker blocks saved PIN selection");

    enrollment.markerReadable = true;
    tile.AuthorizeAutoLogon();
    tile.GetSerialization(&response, &data, nullptr, nullptr);
    Expect(response == CPGSR_RETURN_CREDENTIAL_FINISHED && pinReads == previousPinReads + 1 &&
               savedPinReadUnderLock && passwordCheckedUnderLock && lockDepth == 0,
           "the current saved PIN is used under the enrollment lock and submits with the lock released");

    const unsigned previousPinSeals = savedPinSeals;
    tile.ReportResult(STATUS_SUCCESS, STATUS_SUCCESS, nullptr, nullptr);
    Expect(savedPinSeals == previousPinSeals + 1 && savedPinSealedUnderLock && lockDepth == 0,
           "a successful tap sign-in seals its saved PIN under the attempt's enrollment lock");
    tile.AuthorizeAutoLogon();
    tile.GetSerialization(&response, &data, nullptr, nullptr);
    ++enrollment.revision;
    tile.ReportResult(STATUS_SUCCESS, STATUS_SUCCESS, nullptr, nullptr);
    tile.AuthorizeAutoLogon();
    tile.GetSerialization(&response, &data, nullptr, nullptr);
    tile.ReportResult(STATUS_LOGON_FAILURE, STATUS_SUCCESS, nullptr, nullptr);
    Expect(response == CPGSR_RETURN_CREDENTIAL_FINISHED && savedPinSeals == previousPinSeals + 1 && lockDepth == 0,
           "a tap whose enrollment changed meanwhile, or that failed, seals nothing");

    TileEvents events;
    tile._pCredProvCredentialEvents = &events;
    enrollment.cardError = SCARD_W_WRONG_CHV;
    tile.AuthorizeAutoLogon();
    tile.GetSerialization(&response, &data, nullptr, nullptr);
    Expect(response == CPGSR_NO_CREDENTIAL_FINISHED && savedPinForgottenUnderLock &&
               tileEventWasUnlocked && lockDepth == 0,
           "a refused saved PIN is forgotten before releasing the lock for the UI callback");

    enrollment.cardError = ERROR_SUCCESS;
    wchar_t manualPin[] = L"fixture typed PIN";
    tile._rgFieldStrings[SFI_PIN] = manualPin;
    tile.GetSerialization(&response, &data, nullptr, nullptr);
    tile.ReportResult(STATUS_WRONG_PASSWORD, STATUS_SUCCESS, nullptr, nullptr);
    Expect(response == CPGSR_RETURN_CREDENTIAL_FINISHED && enrollment.stale && lockDepth == 0,
           "typed PIN learning keeps the result associated with the revision this attempt wrote");
}

void CheckPinlessActivation() {
    CEIDCredential tile(L"ICC", true);
    tile._dwRid = 42;
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION data = {};
    CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE response;
    enrollment = {1, true, true, false, 0};
    enrollment.awaitingActivation = true;
    const unsigned previousPinReads = pinReads;
    tile.AuthorizeAutoLogon();
    tile.GetSerialization(&response, &data, nullptr, nullptr);
    Expect(response == CPGSR_NO_CREDENTIAL_FINISHED && pinReads == previousPinReads,
           "the staged enrollment cannot use an automatic or fallback PIN");

    wchar_t typedPin[] = L"fixture typed PIN";
    tile._rgFieldStrings[SFI_PIN] = typedPin;
    tile.GetSerialization(&response, &data, nullptr, nullptr);
    Expect(response == CPGSR_RETURN_CREDENTIAL_FINISHED && enrollment.awaitingActivation && !enrollment.writes,
           "card decryption alone does not save a PIN or activate a staged enrollment");
    tile.ReportResult(STATUS_SUCCESS, STATUS_SUCCESS, nullptr, nullptr);
    Expect(enrollment.activated && !enrollment.awaitingActivation && enrollment.writes == 1,
           "a successful typed-PIN sign-in activates this enrollment and saves the PIN");

    enrollment = {2, true, true, false, 0};
    enrollment.awaitingActivation = true;
    tile.GetSerialization(&response, &data, nullptr, nullptr);
    ++enrollment.revision;
    tile.ReportResult(STATUS_SUCCESS, STATUS_SUCCESS, nullptr, nullptr);
    Expect(enrollment.awaitingActivation && !enrollment.activated && !enrollment.writes,
           "the result of a previous enrollment cannot activate its replacement");

    tile.GetSerialization(&response, &data, nullptr, nullptr);
    tile.ReportResult(STATUS_WRONG_PASSWORD, STATUS_SUCCESS, nullptr, nullptr);
    Expect(enrollment.stale && enrollment.awaitingActivation && !enrollment.activated
           && tile._eMode == CEIDCredential::EidTileStalePassword,
           "an incorrect copied Windows password prompts for the destination password");

    wchar_t typedPassword[] = L"fixture destination password";
    tile._rgFieldStrings[SFI_PASSWORD] = typedPassword;
    enrollment.cardError = SCARD_W_WRONG_CHV;
    tile.GetSerialization(&response, &data, nullptr, nullptr);
    Expect(response == CPGSR_NO_CREDENTIAL_FINISHED && !enrollment.activated,
           "password repair requires the card to accept the supplied PIN");

    enrollment.cardError = ERROR_SUCCESS;
    tile.GetSerialization(&response, &data, nullptr, nullptr);
    Expect(response == CPGSR_RETURN_CREDENTIAL_FINISHED && !enrollment.activated,
           "verified PIN and typed destination password await the Windows sign-in result");
    tile.ReportResult(STATUS_SUCCESS, STATUS_SUCCESS, nullptr, nullptr);
    Expect(enrollment.activated && !enrollment.stale && tile._eMode == CEIDCredential::EidTileLogon,
           "the successful destination password repair activates the staged enrollment");
}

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
    CheckEnrollmentResults();
    CheckPinlessActivation();
    pinReads = 0;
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
    CheckSerializationEnrollment();
}
