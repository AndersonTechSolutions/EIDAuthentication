#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <string.h>

#include "EnrollmentStorage.h"

#pragma comment(lib, "Advapi32.lib")

namespace
{
	const WCHAR LockFileSuffix[] = L"\\EIDAuthentication.Enrollment.lock";

	DWORD GetEffectiveSystemIdentity(BOOL* system)
	{
		HANDLE token = NULL;
		if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token))
		{
			const DWORD error = GetLastError();
			if (error != ERROR_NO_TOKEN)
				return error;
			if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
				return GetLastError();
		}

		alignas(TOKEN_USER) BYTE buffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
		DWORD required = 0;
		const BOOL read = GetTokenInformation(token, TokenUser, buffer, sizeof(buffer), &required);
		const DWORD error = read ? ERROR_SUCCESS : GetLastError();
		if (read)
			*system = IsWellKnownSid(reinterpret_cast<TOKEN_USER*>(buffer)->User.Sid, WinLocalSystemSid);
		CloseHandle(token);
		return error;
	}

	DWORD VerifyAdministrator()
	{
		alignas(DWORD) BYTE sid[SECURITY_MAX_SID_SIZE];
		DWORD size = sizeof(sid);
		BOOL enabled = FALSE;
		if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, sid, &size) ||
			!CheckTokenMembership(NULL, sid, &enabled))
			return GetLastError();
		return enabled ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
	}

	DWORD VerifyLockFile(HANDLE file)
	{
		BY_HANDLE_FILE_INFORMATION info = {};
		if (!GetFileInformationByHandle(file, &info))
			return GetLastError();
		if (GetFileType(file) != FILE_TYPE_DISK ||
			(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
			info.nNumberOfLinks != 1 || info.nFileSizeHigh || info.nFileSizeLow)
			return ERROR_INVALID_DATA;

		PSID owner = NULL;
		PACL acl = NULL;
		PSECURITY_DESCRIPTOR descriptor = NULL;
		DWORD error = GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
			&owner, NULL, &acl, NULL, &descriptor);
		if (error != ERROR_SUCCESS)
			return error;

		SECURITY_DESCRIPTOR_CONTROL control = 0;
		DWORD revision = 0;
		bool system = false, admins = false;
		if (owner && (IsWellKnownSid(owner, WinLocalSystemSid) || IsWellKnownSid(owner, WinBuiltinAdministratorsSid)) &&
			acl && acl->AceCount == 2 && GetSecurityDescriptorControl(descriptor, &control, &revision) &&
			(control & SE_DACL_PROTECTED))
		{
			for (DWORD i = 0; i < acl->AceCount; ++i)
			{
				PVOID entry = NULL;
				if (!GetAce(acl, i, &entry))
					break;
				const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(entry);
				if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || ace->Header.AceFlags ||
					ace->Mask != FILE_ALL_ACCESS)
					break;
				PSID sid = const_cast<PDWORD>(&ace->SidStart);
				system = system || IsWellKnownSid(sid, WinLocalSystemSid);
				admins = admins || IsWellKnownSid(sid, WinBuiltinAdministratorsSid);
			}
		}
		error = system && admins ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
		LocalFree(descriptor);
		return error;
	}

	struct OwnedEnrollmentFile
	{
		HANDLE file = NULL;
		unsigned depth = 0;

		~OwnedEnrollmentFile()
		{
			if (file)
				CloseHandle(file);
		}
	};

	// The library is statically linked into each caller. Reentry from a
	// compound operation on the same thread keeps its existing exclusive handle.
	thread_local OwnedEnrollmentFile enrollmentFile;
}

DWORD EIDCheckLocalSystem()
{
	BOOL system = FALSE;
	const DWORD error = GetEffectiveSystemIdentity(&system);
	if (error != ERROR_SUCCESS)
		return error;
	return system ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
}

DWORD EIDLockEnrollment(HANDLE* lock)
{
	if (!lock)
		return ERROR_INVALID_PARAMETER;
	*lock = NULL;
	if (enrollmentFile.file)
	{
		++enrollmentFile.depth;
		*lock = enrollmentFile.file;
		return ERROR_SUCCESS;
	}

	BOOL system = FALSE;
	DWORD error = GetEffectiveSystemIdentity(&system);
	if (error != ERROR_SUCCESS)
		return error;
	if (!system)
	{
		error = VerifyAdministrator();
		if (error != ERROR_SUCCESS)
			return error;
	}

	// The shared Windows root is neither per-session nor redirected for WOW64.
	// Its installation ACL prevents ordinary users from planting the file name.
	WCHAR path[MAX_PATH];
	const UINT length = GetSystemWindowsDirectoryW(path, ARRAYSIZE(path));
	if (!length)
		return GetLastError();
	if (length > ARRAYSIZE(path) - ARRAYSIZE(LockFileSuffix))
		return ERROR_INSUFFICIENT_BUFFER;
	memcpy(path + length, LockFileSuffix, sizeof(LockFileSuffix));

	// Both creators use high integrity so an elevated administrator can
	// reopen a marker created by a LocalSystem process.
	PSECURITY_DESCRIPTOR descriptor = NULL;
	if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
		system ? L"O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)S:(ML;;NW;;;HI)" : L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)S:(ML;;NW;;;HI)",
		SDDL_REVISION_1, &descriptor, NULL))
		return GetLastError();
	SECURITY_ATTRIBUTES attributes = { sizeof(attributes), descriptor, FALSE };

	// The operating system releases exclusive handles on process exit.
	// The empty marker stays in place between acquisitions.
	const ULONGLONG start = GetTickCount64();
	HANDLE file;
	for (;;)
	{
		file = CreateFileW(path, GENERIC_READ, 0, &attributes,
			OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
		if (file != INVALID_HANDLE_VALUE)
			break;
		error = GetLastError();
		if (error != ERROR_SHARING_VIOLATION)
			break;
		if (GetTickCount64() - start >= 30000)
		{
			error = ERROR_TIMEOUT;
			break;
		}
		Sleep(20);
	}
	LocalFree(descriptor);
	if (file == INVALID_HANDLE_VALUE)
		return error;

	error = VerifyLockFile(file);
	if (error != ERROR_SUCCESS)
	{
		CloseHandle(file);
		return error;
	}
	enrollmentFile.file = file;
	enrollmentFile.depth = 1;
	*lock = file;
	return ERROR_SUCCESS;
}

void EIDUnlockEnrollment(HANDLE lock)
{
	if (lock && lock == enrollmentFile.file && --enrollmentFile.depth == 0)
	{
		const DWORD error = GetLastError();
		CloseHandle(lock);
		enrollmentFile.file = NULL;
		SetLastError(error);
	}
}
