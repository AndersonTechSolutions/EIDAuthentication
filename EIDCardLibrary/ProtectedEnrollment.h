#pragma once

#include <windows.h>

// Internal, statically linked entry points for the LocalSystem import endpoint.
// An all-zero revision denotes an account with no existing enrollment data.
// Neither function exposes the stored credential or PIN.
BOOL EIDReadEnrollmentRevision(PCWSTR account, PCWSTR expectedSid, BYTE revision[16]);
BOOL EIDCommitProtectedEnrollment(PCWSTR account, PCWSTR expectedSid,
	const BYTE expectedRevision[16], const BYTE expectedCertSha256[32],
	const BYTE* credential, DWORD credentialSize, PCWSTR pin, BYTE committedRevision[16]);
