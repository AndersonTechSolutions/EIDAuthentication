#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

#define __in
#define UNICODE
#define LPBYTE PBYTE
#define _T(text) L##text
#define __out
#define __in_opt
#undef __try
#define __try do
#define __leave break
#define __finally while (false);
#define _tcslen std::wcslen
#define ARRAYSIZE(array) (sizeof(array) / sizeof((array)[0]))

using DWORD = std::uint32_t;
using LONG = std::int32_t;
using USHORT = std::uint16_t;
using BOOL = bool;
using CHAR = char;
using TCHAR = wchar_t;
using BYTE = unsigned char;
using PWSTR = wchar_t*;
using LPSTR = char*;
using HCRYPTKEY = int;
using WCHAR = wchar_t;
using PBYTE = unsigned char*;
using LPCTSTR = const wchar_t*;
using HCRYPTPROV = int;
using SCARDCONTEXT = int;
using DWORD_PTR = std::uintptr_t;
using PVOID = void*;
using LPTSTR = wchar_t*;

constexpr bool TRUE = true, FALSE = false;
constexpr DWORD ERROR_SUCCESS = 0;
constexpr DWORD SCARD_E_SHARING_VIOLATION = 0x8010000b;
constexpr DWORD SCARD_E_NO_SMARTCARD = 0x8010000c;
constexpr DWORD SCARD_W_RESET_CARD = 0x80100068;
constexpr DWORD NTE_BAD_KEYSET = 0x80090016;
constexpr DWORD SCARD_S_SUCCESS = 0, SCARD_SCOPE_USER = 0;
constexpr DWORD SCARD_STATE_UNAWARE = 0;
constexpr DWORD SCARD_STATE_EMPTY = 16, SCARD_STATE_PRESENT = 32;
constexpr DWORD PP_SMARTCARD_READER = 43, PP_CONTAINER = 6, PP_ENUMCONTAINERS = 2, CRYPT_FIRST = 1, CRYPT_NEXT = 2, CP_ACP = 0;
constexpr DWORD KP_CERTIFICATE = 26;
constexpr DWORD PROV_RSA_FULL = 1, CRYPT_SILENT = 64;
constexpr int WINEVENT_LEVEL_INFO = 0, WINEVENT_LEVEL_WARNING = 1, WINEVENT_LEVEL_VERBOSE = 2;
constexpr DWORD CERT_KEY_PROV_INFO_PROP_ID = 2, AT_KEYEXCHANGE = 1, AT_SIGNATURE = 2;
constexpr DWORD PP_KEYEXCHANGE_PIN = 32, PP_SIGNATURE_PIN = 33, KP_BLOCKLEN = 8;
constexpr DWORD ERROR_INVALID_PARAMETER = 87, ERROR_OUTOFMEMORY = 14;

constexpr DWORD SCARD_STATE_CHANGED = 2, SCARD_STATE_EXCLUSIVE = 128, SCARD_STATE_MUTE = 512;
constexpr DWORD SCARD_AUTOALLOCATE = -1;
constexpr DWORD_PTR EID_READER_REPORTED = 1, EID_READER_AT_STARTUP = 2;
enum Event { EIDCPRSConnectingAtStartup, EIDCPRSConnecting, EIDCPRSDisconnected };

struct SCARD_READERSTATE {
    LPCTSTR szReader;
    DWORD dwCurrentState;
    DWORD dwEventState;
    PVOID pvUserData;
    unsigned char rgbAtr[36];
};

struct SimulatedCard {
    std::vector<DWORD> acquireErrors;
    DWORD acquireCalls = 0;
    DWORD fallbackCalls = 0;
    DWORD lastError = 0;
    DWORD waitedMs = 0;
    DWORD removeAtMs = 3001;
    USHORT activity = 9;
    DWORD replaceAtMs = 3001;
    bool checkedWrongReader = false;
    bool alternateReaderAvailable = false;
    DWORD replaceOnAcquisition = 0;
    const char* fallbackReader = "PICC";
};

SimulatedCard card;

struct CRYPT_KEY_PROV_INFO {
    LPCTSTR pwszContainerName;
    LPCTSTR pwszProvName;
    DWORD dwProvType;
    DWORD dwKeySpec;
};
using PCRYPT_KEY_PROV_INFO = CRYPT_KEY_PROV_INFO*;
struct CERT_PUBLIC_KEY_INFO { HCRYPTPROV provider = 0; };
using PCERT_PUBLIC_KEY_INFO = CERT_PUBLIC_KEY_INFO*;
struct CertInfo { CERT_PUBLIC_KEY_INFO SubjectPublicKeyInfo; };
struct CertContext { CertInfo* pCertInfo; };
using PCCERT_CONTEXT = const CertContext*;
constexpr DWORD X509_ASN_ENCODING = 1, NTE_BAD_PUBLIC_KEY = 0x80090015;
struct EIDCardLocation { LPCTSTR ReaderName; USHORT ActivityCount; BOOL TrackActivity; };
bool nativeVendorOnly = false;
bool pinTest = false;
bool certificateAcquires = true;
bool certificateMatches = true;
bool namedCertificateAcquires = false;
bool readerDefaultAcquires = false;
bool readerNamedAcquires = false;
HCRYPTPROV publishedContext = 0;
std::wstring publishedContainer;
BOOL CreateItemFromCertificateBlob(HCRYPTPROV context, LPCTSTR, LPCTSTR, LPCTSTR, LPCTSTR name,
                                   DWORD, USHORT, PBYTE, DWORD, BOOL) {
    publishedContext = context;
    publishedContainer = name;
    return context != 0;
}
BOOL CryptExportPublicKeyInfo(HCRYPTPROV provider, DWORD, DWORD, PCERT_PUBLIC_KEY_INFO info, DWORD* size) {
    if (info) info->provider = provider;
    *size = sizeof(CERT_PUBLIC_KEY_INFO);
    return TRUE;
}
BOOL CertComparePublicKeyInfo(DWORD, PCERT_PUBLIC_KEY_INFO info, const CERT_PUBLIC_KEY_INFO*) {
    return certificateMatches || (readerNamedAcquires && info->provider == 2);
}
DWORD pinCalls = 0;
constexpr DWORD CRYPT_ACQUIRE_SILENT_FLAG = 64, CRYPT_ACQUIRE_USE_PROV_INFO_FLAG = 2;
void* EIDAlloc(DWORD size) { return std::malloc(size); }
void SecureZeroMemory(void* mem, std::size_t size) { std::memset(mem, 0, size); }
void SetLastError(DWORD error) { card.lastError = error; }
bool CertGetCertificateContextProperty(PCCERT_CONTEXT, DWORD, void* info, DWORD* size) {
    *size = sizeof(CRYPT_KEY_PROV_INFO);
    if (info) *static_cast<PCRYPT_KEY_PROV_INFO>(info) = {L"native", L"provider", PROV_RSA_FULL, AT_KEYEXCHANGE};
    return true;
}
bool CryptAcquireCertificatePrivateKey(PCCERT_CONTEXT, DWORD, void*, HCRYPTPROV* prov, DWORD*, BOOL* freeProv) {
    *prov = certificateAcquires ? 1 : 0;
    *freeProv = certificateAcquires;
    return certificateAcquires;
}
bool CryptGetUserKey(HCRYPTPROV, DWORD, HCRYPTKEY* key) { *key = 1; return true; }
bool CryptGetKeyParam(HCRYPTKEY, DWORD, PBYTE out, DWORD*, DWORD) {
    *reinterpret_cast<DWORD*>(out) = 32;
    return true;
}
int WideCharToMultiByte(DWORD, DWORD, PWSTR, int, LPSTR out, DWORD, void*, void*) {
    out[0] = 'x';
    out[1] = 0;
    return 2;
}
bool CryptSetProvParam(HCRYPTPROV, DWORD, PBYTE, DWORD) { ++pinCalls; return true; }
bool CryptDecrypt(HCRYPTKEY, void*, BOOL, DWORD, PBYTE, DWORD*) { return true; }
void CryptDestroyKey(HCRYPTKEY) {}
class CStoredCredentialManager {
public:
    BOOL GetResponseFromCryptedChallenge(PBYTE, DWORD, PCCERT_CONTEXT, PWSTR, PBYTE*, DWORD*, const EIDCardLocation*);
};

BOOL CryptAcquireContext(HCRYPTPROV* prov, LPCTSTR container, LPCTSTR, DWORD, DWORD) {
    if (nativeVendorOnly) {
        *prov = 1;
        return container && std::wstring(container) == L"native";
    }
    if (!container) {
        ++card.fallbackCalls;
        if (pinTest) *prov = 1;
        return pinTest || card.alternateReaderAvailable;
    }
    if (pinTest) {
        if (readerNamedAcquires && std::wstring(container) == LR"(\\.\ICC\piv-key)") {
            *prov = 2;
            return true;
        }
        if (readerDefaultAcquires && std::wstring(container) == LR"(\\.\ICC\)") {
            *prov = 1;
            return true;
        }
        if (!namedCertificateAcquires || std::wstring(container) != L"native") return false;
        *prov = 1;
        return true;
    }
    const auto attempt = card.acquireCalls++;
    if (card.acquireCalls == card.replaceOnAcquisition) card.activity += 2;
    card.lastError = card.acquireErrors[attempt < card.acquireErrors.size()
        ? attempt : card.acquireErrors.size() - 1];
    return card.lastError == ERROR_SUCCESS;
}

LONG SCardEstablishContext(DWORD, void*, void*, SCARDCONTEXT* context) {
    *context = 1;
    return SCARD_S_SUCCESS;
}
LONG SCardGetStatusChange(SCARDCONTEXT, DWORD, SCARD_READERSTATE* state, DWORD) {
    card.checkedWrongReader |= std::wstring(state->szReader) != L"ICC";
    const DWORD activity = card.activity + (card.waitedMs >= card.replaceAtMs ? 2 : 0);
    state->dwEventState = (activity << 16) |
        (card.waitedMs < card.removeAtMs ? SCARD_STATE_PRESENT : SCARD_STATE_EMPTY);
    return SCARD_S_SUCCESS;
}
LONG SCardReleaseContext(SCARDCONTEXT) { return SCARD_S_SUCCESS; }
DWORD GetLastError() { return card.lastError; }
void Sleep(DWORD delay) { card.waitedMs += delay; }
void EIDCardLibraryTrace(int, const wchar_t*, ...) {}
void EIDFree(void* ptr) { if (pinTest) std::free(ptr); }
void CryptReleaseContext(HCRYPTPROV, DWORD) {}
BOOL CryptGetProvParam(HCRYPTPROV, DWORD parameter, PBYTE data, DWORD* length, DWORD flags) {
    const char* value = parameter == PP_SMARTCARD_READER ? card.fallbackReader :
        parameter == PP_CONTAINER || (parameter == PP_ENUMCONTAINERS && readerNamedAcquires && flags == CRYPT_FIRST)
        ? "piv-key" : nullptr;
    if (!value) return false;
    const auto size = std::strlen(value) + 1;
    if (size > *length) return false;
    std::memcpy(data, value, size);
    *length = static_cast<DWORD>(size);
    return true;
}
int MultiByteToWideChar(DWORD, DWORD, const char* input, int, WCHAR* output, int capacity) {
    const std::string text(input);
    if (text.size() >= static_cast<std::size_t>(capacity)) return 0;
    std::copy(text.begin(), text.end(), output);
    output[text.size()] = L'\0';
    return static_cast<int>(text.size() + 1);
}

std::vector<Event> events;
void Callback(Event event, LPCTSTR, LPCTSTR, USHORT) { events.push_back(event); }
LONG SCardListCards(SCARDCONTEXT, unsigned char*, void*, int, LPTSTR, DWORD*) { return SCARD_S_SUCCESS; }
void SCardFreeMemory(SCARDCONTEXT, void*) {}

#include "autologon-retry.inc"

bool allPassed = true;
void ExpectRetry(const char* test, SimulatedCard input, bool success,
                 DWORD acquireCalls, DWORD waitedMs, DWORD fallbackCalls,
                 BOOL trackInsertion = TRUE, USHORT activityCount = 9) {
    card = input;
    const BOOL result = AcquireForTest(trackInsertion, activityCount);
    if (result != success || card.acquireCalls != acquireCalls ||
        card.waitedMs != waitedMs || card.fallbackCalls != fallbackCalls || card.checkedWrongReader) {
        std::fprintf(stderr, "FAIL %s: result=%d, attempts=%u, wait=%u ms, fallback=%u\n",
                     test, result, card.acquireCalls, card.waitedMs, card.fallbackCalls);
        allPassed = false;
        return;
    }
    std::printf("PASS %s\n", test);
}

int main() {
    ExpectRetry("no-card error while ICC is present is retried",
        {{SCARD_E_NO_SMARTCARD, ERROR_SUCCESS}}, true, 2, 200, 0);
    ExpectRetry("reset and sharing errors are retried",
        {{SCARD_W_RESET_CARD, SCARD_E_SHARING_VIOLATION, ERROR_SUCCESS}}, true, 3, 400, 0);
    ExpectRetry("persistent busy error stops after a 3000 ms retry budget",
        {{SCARD_E_NO_SMARTCARD}}, false, 16, 3000, 0);
    SimulatedCard otherReader{{SCARD_E_NO_SMARTCARD}};
    otherReader.alternateReaderAvailable = true;
    ExpectRetry("observed insertion cannot acquire a different reader's default",
        otherReader, false, 16, 3000, 0);
    SimulatedCard removed{{SCARD_E_NO_SMARTCARD}};
    removed.removeAtMs = 100;
    ExpectRetry("removal during backoff skips retry and default fallback",
        removed, false, 1, 200, 0);
    SimulatedCard replaced{{SCARD_E_NO_SMARTCARD, ERROR_SUCCESS}};
    replaced.replaceAtMs = 100;
    ExpectRetry("replacement during backoff is not retried as the original insertion",
        replaced, false, 1, 200, 0);
    SimulatedCard switchedDuringAcquire{{SCARD_E_NO_SMARTCARD, ERROR_SUCCESS}};
    switchedDuringAcquire.replaceOnAcquisition = 2;
    ExpectRetry("successful retry must still belong to the observed insertion",
        switchedDuringAcquire, false, 2, 200, 0);
    SimulatedCard fallback{{NTE_BAD_KEYSET}};
    fallback.alternateReaderAvailable = true;
    ExpectRetry("ordinary fallback rejects a context reported on a different reader",
        fallback, false, 1, 0, 1);
    fallback.fallbackReader = nullptr;
    ExpectRetry("ordinary fallback rejects a context with no reader identity",
        fallback, false, 1, 0, 1);
    fallback.fallbackReader = "ICC";
    ExpectRetry("ordinary fallback accepts a context confirmed on the observed reader",
        fallback, true, 1, 0, 1);
    ExpectRetry("legacy callers retain the ordinary CSP fallback",
        {{NTE_BAD_KEYSET}}, false, 1, 0, 1, FALSE, 0);
    switchedDuringAcquire.activity = 0;
    ExpectRetry("observed activity zero is checked like any other count",
        switchedDuringAcquire, false, 2, 200, 0, TRUE, 0);
    SCARD_READERSTATE reader{L"ICC", 0, (9u << 16) | SCARD_STATE_PRESENT | SCARD_STATE_CHANGED};
    ObserveReader(reader, true);
    reader.dwEventState |= SCARD_STATE_EXCLUSIVE;
    ObserveReader(reader, false);
    reader.dwEventState = (11u << 16) | SCARD_STATE_PRESENT | SCARD_STATE_CHANGED;
    ObserveReader(reader, false);
    if (events != std::vector<Event>{EIDCPRSConnectingAtStartup, EIDCPRSDisconnected, EIDCPRSConnecting}) {
        std::fputs("FAIL replacement must be reported without an intervening empty sample\n", stderr);
        allPassed = false;
    } else {
        std::puts("PASS replacement is reported without an intervening empty sample");
    }
    nativeVendorOnly = true;
    card.fallbackReader = "ICC";
    if (!ReopenForTest()) {
        std::fputs("FAIL vendor container on the observed reader must produce a usable context\n", stderr);
        allPassed = false;
    } else {
        std::puts("PASS native vendor name can reopen on the observed reader");
    }
    card.fallbackReader = "PICC";
    if (ReopenForTest() || LegacyLookupForTest()) {
        std::fputs("FAIL vendor or legacy lookup accepted a context from another reader\n", stderr);
        allPassed = false;
    } else {
        std::puts("PASS vendor reopen and legacy lookup reject another reader");
    }
    card.fallbackReader = "ICC";
    if (!LegacyLookupForTest()) {
        std::fputs("FAIL legacy lookup rejected its matching named reader context\n", stderr);
        allPassed = false;
    } else {
        std::puts("PASS legacy lookup accepts the expected reader");
    }
    nativeVendorOnly = false;
    PublishDefaultForTest();
    if (publishedContext != 1 || publishedContainer != L"piv-key") {
        std::fputs("FAIL default-only tile must retain the provider and exact container name\n", stderr);
        allPassed = false;
    } else {
        std::puts("PASS default-only tile retains the provider and exact container name");
    }
    pinTest = true;
    CStoredCredentialManager manager;
    BYTE challenge[1] = {0};
    wchar_t pin[] = L"fixture";
    CertInfo info{};
    const CertContext certificate{&info};
    const EIDCardLocation location{L"ICC", 9, TRUE};
    card = {{ERROR_SUCCESS}};
    card.fallbackReader = "ICC";
    for (bool acquired : {false, true}) {
        certificateAcquires = acquired;
        certificateMatches = false;
        pinCalls = 0;
        PBYTE response = nullptr;
        DWORD size = 0;
        const BOOL result = manager.GetResponseFromCryptedChallenge(challenge, 1, &certificate, pin, &response, &size, &location);
        EIDFree(response);
        if (result || pinCalls != 0) {
            std::fprintf(stderr, "FAIL PIN must remain unused when the %s\n",
                acquired ? "key differs from the selected certificate" : "selected key cannot be opened");
            allPassed = false;
        } else {
            std::printf("PASS PIN remains unused when the %s\n",
                acquired ? "key differs from the selected certificate" : "selected key cannot be opened");
        }
    }
    certificateAcquires = false;
    namedCertificateAcquires = true;
    certificateMatches = true;
    auto checkPin = [&](const char* test, bool expected) {
        pinCalls = 0;
        PBYTE response = nullptr;
        DWORD size = 0;
        const BOOL result = manager.GetResponseFromCryptedChallenge(challenge, 1, &certificate, pin, &response, &size, &location);
        EIDFree(response);
        if (result != expected || pinCalls != (expected ? 1u : 0u)) {
            std::fprintf(stderr, "FAIL %s\n", test);
            allPassed = false;
        } else {
            std::printf("PASS %s\n", test);
        }
    };
    card.fallbackReader = "PICC";
    checkPin("wrong reader never receives the PIN even when the key matches", false);
    card.fallbackReader = "ICC";
    card.activity = 11;
    checkPin("replacement on the same reader never receives the PIN", false);
    card.activity = 9;
    checkPin("matching certificate, reader and insertion can present the PIN", true);
    namedCertificateAcquires = false;
    readerDefaultAcquires = true;
    checkPin("PIV sign-in recovers an unavailable recorded container on the same reader", true);
    certificateMatches = false;
    checkPin("reader recovery never presents a PIN to a different key", false);
    readerNamedAcquires = true;
    checkPin("PIV recovery can resolve a non-default key on the same reader", true);
    card.activity = 11;
    checkPin("PIV recovery rejects changed activity before PIN", false);
    return allPassed ? 0 : 1;
}
