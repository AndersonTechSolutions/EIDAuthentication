#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#define __in

using DWORD = std::uint32_t;
using LONG = std::int32_t;
using USHORT = std::uint16_t;
using BOOL = bool;
using LPCTSTR = const wchar_t*;
using HCRYPTPROV = int;
using SCARDCONTEXT = int;

constexpr bool TRUE = true, FALSE = false;
constexpr DWORD ERROR_SUCCESS = 0;
constexpr DWORD SCARD_E_SHARING_VIOLATION = 0x8010000b;
constexpr DWORD SCARD_E_NO_SMARTCARD = 0x8010000c;
constexpr DWORD SCARD_W_RESET_CARD = 0x80100068;
constexpr DWORD NTE_BAD_KEYSET = 0x80090016;
constexpr DWORD SCARD_S_SUCCESS = 0, SCARD_SCOPE_USER = 0;
constexpr DWORD SCARD_STATE_UNAWARE = 0;
constexpr DWORD SCARD_STATE_EMPTY = 16, SCARD_STATE_PRESENT = 32;
constexpr DWORD PROV_RSA_FULL = 1, CRYPT_SILENT = 64;
constexpr int WINEVENT_LEVEL_INFO = 0, WINEVENT_LEVEL_WARNING = 1;

struct SCARD_READERSTATE {
    LPCTSTR szReader;
    DWORD dwCurrentState;
    DWORD dwEventState;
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
};

SimulatedCard card;

BOOL CryptAcquireContext(HCRYPTPROV*, LPCTSTR container, LPCTSTR, DWORD, DWORD) {
    if (!container) {
        ++card.fallbackCalls;
        return false;
    }
    const auto attempt = card.acquireCalls++;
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
void EIDFree(void*) {}

#include "autologon-retry.inc"

void ExpectRetry(const char* test, SimulatedCard input, bool success,
                 DWORD acquireCalls, DWORD waitedMs, DWORD fallbackCalls) {
    card = input;
    const BOOL result = AcquireForTest();
    if (result != success || card.acquireCalls != acquireCalls ||
        card.waitedMs != waitedMs || card.fallbackCalls != fallbackCalls || card.checkedWrongReader) {
        std::fprintf(stderr, "FAIL %s: result=%d, attempts=%u, wait=%u ms, fallback=%u\n",
                     test, result, card.acquireCalls, card.waitedMs, card.fallbackCalls);
        std::exit(1);
    }
    std::printf("PASS %s\n", test);
}

int main() {
    ExpectRetry("no-card error while ICC is present is retried",
        {{SCARD_E_NO_SMARTCARD, ERROR_SUCCESS}}, true, 2, 200, 0);
    ExpectRetry("reset and sharing errors are retried",
        {{SCARD_W_RESET_CARD, SCARD_E_SHARING_VIOLATION, ERROR_SUCCESS}}, true, 3, 400, 0);
    ExpectRetry("persistent busy error stops after a 3000 ms retry budget",
        {{SCARD_E_NO_SMARTCARD}}, false, 16, 3000, 1);
    SimulatedCard removed{{SCARD_E_NO_SMARTCARD}};
    removed.removeAtMs = 100;
    ExpectRetry("removal during backoff skips retry and default fallback",
        removed, false, 1, 200, 0);
    SimulatedCard replaced{{SCARD_E_NO_SMARTCARD, ERROR_SUCCESS}};
    replaced.replaceAtMs = 100;
    ExpectRetry("replacement during backoff is not retried as the original insertion",
        replaced, false, 1, 200, 0);
    ExpectRetry("unrelated CSP error uses the existing fallback immediately",
        {{NTE_BAD_KEYSET}}, false, 1, 0, 1);
}
