#pragma once

#include <windows.h>

// Internal, statically linked entry points for the LocalSystem import endpoint.
// An all-zero revision denotes an account with no existing enrollment data.
// Neither function exposes the stored credential or PIN.
BOOL EIDReadEnrollmentRevision(PCWSTR account, PCWSTR expectedSid, BYTE revision[16]);
BOOL EIDCommitProtectedEnrollment(PCWSTR account, PCWSTR expectedSid,
	const BYTE expectedRevision[16], const BYTE expectedCertSha256[32],
	const BYTE* credential, DWORD credentialSize, PCWSTR pin, BYTE committedRevision[16]);

// An exact revision can supersede an unactivated stage. An activated enrollment is occupied.
BOOL EIDStageProtectedEnrollment(PCWSTR account, PCWSTR expectedSid,
	const BYTE expectedRevision[16], const BYTE expectedCertSha256[32],
	const BYTE* credential, DWORD credentialSize, ULONGLONG expiresAt, BYTE transferId[16]);
// ERROR_NOT_FOUND identifies an absent or superseded transfer. ERROR_NOT_READY
// leaves the matching transfer intact but without current activation evidence.
BOOL EIDReadEnrollmentActivation(PCWSTR account, PCWSTR expectedSid, const BYTE transferId[16],
	const BYTE expectedCertSha256[32], BYTE activationRevision[16]);
// Returns only the card-encrypted record. Release it with HeapFree after wiping it.
BOOL EIDExportCryptedEnrollment(PCWSTR account, PCWSTR expectedSid, const BYTE expectedCertSha256[32],
	ULONGLONG expiresAt, DWORD maxCredentialSize, PBYTE* credential, DWORD* credentialSize);
