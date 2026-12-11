#pragma once

#include <windows.h>
#include <wincrypt.h>

// The cross-process lock supports same-thread reentry. Keep it for compound
// operations spanning credential, saved PIN, and stale-password state.
DWORD EIDLockEnrollment(HANDLE* lock);
void EIDUnlockEnrollment(HANDLE lock);
DWORD EIDCheckLocalSystem();

class EnrollmentLock
{
public:
	EnrollmentLock() : Lock(NULL), Error(EIDLockEnrollment(&Lock)) {}
	~EnrollmentLock() { EIDUnlockEnrollment(Lock); }
	DWORD Status() const { return Error; }

	EnrollmentLock(const EnrollmentLock&) = delete;
	EnrollmentLock& operator=(const EnrollmentLock&) = delete;

private:
	HANDLE Lock;
	DWORD Error;
};

BOOL EIDReadEnrollmentMarker(DWORD rid, BYTE revision[16], BOOL* versioned, BOOL* needsActivation = NULL);
BOOL EIDEnrollmentCertificateMatches(DWORD rid, PCCERT_CONTEXT certificate);

// Internal entry points used by legacy credential, auto-logon and stale-state APIs.
DWORD EIDLoadEnrollmentCredential(DWORD rid, PBYTE* credential, DWORD* credentialSize);
DWORD EIDStoreEnrollmentCredential(DWORD rid, const BYTE* credential, DWORD credentialSize,
	BOOL manualImport = FALSE, BOOL preserveTransfer = FALSE);
BOOL EIDActivateEnrollment(DWORD rid, const BYTE expectedRevision[16], PCWSTR typedPin);
DWORD EIDLoadEnrollmentPin(DWORD rid, BOOL allowStationPin, PWSTR* pin);
DWORD EIDStoreEnrollmentPin(DWORD rid, PCWSTR pin);
DWORD EIDLoadEnrollmentStale(DWORD rid, BOOL* stale);
DWORD EIDStoreEnrollmentStale(DWORD rid, BOOL stale);
