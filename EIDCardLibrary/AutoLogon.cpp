/*	EID Authentication
    Copyright (C) 2009 Vincent Le Toux

    This library is free software; you can redistribute it and/or
    modify it under the terms of the GNU Lesser General Public
    License version 2.1 as published by the Free Software Foundation.

    This library is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
    Lesser General Public License for more details.

    You should have received a copy of the GNU Lesser General Public
    License along with this library; if not, write to the Free Software
    Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
*/

#include <ntstatus.h>
#define WIN32_NO_STATUS
#include <windows.h>
#include <tchar.h>
#include <stdio.h>
#include <Ntsecapi.h>

#include "EidCardLibrary.h"
#include "Tracing.h"
#include "AutoLogon.h"
#include "EnrollmentStorage.h"

#pragma comment(lib,"advapi32")

#include "GPO.h"

static BOOL StorePin(__in DWORD dwRid, __in_opt PCWSTR szPin)
{
	const DWORD error = EIDStoreEnrollmentPin(dwRid, szPin);
	SetLastError(error);
	return error == ERROR_SUCCESS;
}

static BOOL RetrievePin(__in DWORD dwRid, __out PWSTR* pszPin)
{
	const DWORD error = EIDLoadEnrollmentPin(dwRid, FALSE, pszPin);
	SetLastError(error);
	return error == ERROR_SUCCESS;
}

BOOL EIDSetAutoLogonPin(__in_opt PCWSTR szPin)
{
	return StorePin(0, szPin);
}

BOOL EIDSetUserAutoLogonPin(__in DWORD dwRid, __in_opt PCWSTR szPin)
{
	if (!dwRid)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	return StorePin(dwRid, szPin);
}

BOOL EIDGetAutoLogonPin(__in DWORD dwRid, __out PWSTR* pszPin)
{
	const DWORD error = EIDLoadEnrollmentPin(dwRid, TRUE, pszPin);
	SetLastError(error);
	return error == ERROR_SUCCESS;
}

// does not open a sealed PIN : one the TPM refuses makes the tile ask for the PIN
BOOL EIDHasAutoLogonPin(__in DWORD dwRid)
{
	BOOL fSealed = FALSE;
	const DWORD error = EIDQueryEnrollmentPin(dwRid, TRUE, &fSealed);
	SetLastError(error);
	return error == ERROR_SUCCESS;
}

VOID EIDLearnUserAutoLogonPin(__in DWORD dwRid, __in PCWSTR szPin)
{
	PWSTR szStoredPin = NULL;
	if (!dwRid || !szPin || !szPin[0] || !GetPolicyValue(AutoLogonOnCardInsert))
	{
		return;
	}
	EnrollmentLock lock;
	if (lock.Status() != ERROR_SUCCESS)
	{
		return;
	}
	PCWSTR szReason = L"first PIN sign-in on this computer";
	// write only when it changed (the PIN can come from the secret itself)
	if (RetrievePin(dwRid, &szStoredPin))
	{
		BOOL fSame = (wcscmp(szStoredPin, szPin) == 0);
		SecureZeroMemory(szStoredPin, wcslen(szStoredPin) * sizeof(WCHAR));
		EIDFree(szStoredPin);
		if (fSame)
		{
			// seals it if it is still saved in legacy form
			EIDProtectEnrollmentPin(dwRid, FALSE);
			return;
		}
		szReason = L"the PIN changed";
	}
	else if (GetLastError() != ERROR_FILE_NOT_FOUND)
	{
		szReason = L"the saved PIN could not be read";
	}
	if (!StorePin(dwRid, szPin))
	{
		EIDCardLibraryTrace(WINEVENT_LEVEL_WARNING,L"Unable to learn the PIN of rid 0x%x : 0x%08x", dwRid, GetLastError());
		return;
	}
	EIDAuditEvent(EVENTLOG_INFORMATION_TYPE, EID_EVENT_PIN_LEARNT,
		L"Saved the tap sign-in PIN of account RID 0x%X after a PIN sign-in (%s).",
		dwRid, szReason);
}

BOOL EIDIsAutoLogonPinStored(__in DWORD dwRid)
{
	BOOL fSealed = FALSE;
	const DWORD error = EIDQueryEnrollmentPin(dwRid, FALSE, &fSealed);
	SetLastError(error);
	return error == ERROR_SUCCESS;
}

BOOL EIDIsPasswordStale(__in DWORD dwRid)
{
	BOOL stale = TRUE;
	const DWORD error = EIDLoadEnrollmentStale(dwRid, &stale);
	SetLastError(error);
	return stale;
}

VOID EIDSetPasswordStale(__in DWORD dwRid, __in BOOL fStale)
{
	const DWORD error = EIDStoreEnrollmentStale(dwRid, fStale);
	if (error != ERROR_SUCCESS)
	{
		EIDCardLibraryTrace(WINEVENT_LEVEL_WARNING,L"Unable to set the stale flag of rid 0x%x : 0x%08x", dwRid, error);
	}
	SetLastError(error);
}

BOOL EIDForgetUserAutoLogonPin(__in DWORD dwRid)
{
	EnrollmentLock lock;
	if (lock.Status() != ERROR_SUCCESS)
	{
		SetLastError(lock.Status());
		return FALSE;
	}
	if (!dwRid)
		return FALSE;
	BOOL sealed = FALSE;
	const DWORD error = EIDQueryEnrollmentPin(dwRid, FALSE, &sealed);
	if (error != ERROR_SUCCESS && error != ERROR_INVALID_DATA && error != ERROR_DECRYPTION_FAILED)
	{
		SetLastError(error);
		return FALSE;
	}
	return StorePin(dwRid, NULL);
}

#define EID_EVENT_KEY L"SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application\\" EID_EVENT_SOURCE
// no message file of our own : the one of .NET (part of Windows) formats every event id as "%1"
#define EID_EVENT_MESSAGE_FILE L"%SystemRoot%\\Microsoft.NET\\Framework64\\v4.0.30319\\EventLogMessages.dll"

VOID EIDAuditEvent(__in WORD wType, __in DWORD dwEventId, __in PCWSTR szFormat, ...)
{
	WCHAR szMessage[512];
	va_list ap;
	va_start(ap, szFormat);
	_vsnwprintf_s(szMessage, ARRAYSIZE(szMessage), _TRUNCATE, szFormat, ap);
	va_end(ap);
	HANDLE hEventLog = RegisterEventSourceW(NULL, EID_EVENT_SOURCE);
	if (!hEventLog)
	{
		EIDCardLibraryTrace(WINEVENT_LEVEL_WARNING,L"Error 0x%08x returned by RegisterEventSource", GetLastError());
		return;
	}
	LPCWSTR rgszStrings[1] = {szMessage};
	if (!ReportEventW(hEventLog, wType, 0, dwEventId, NULL, 1, 0, rgszStrings, NULL))
	{
		EIDCardLibraryTrace(WINEVENT_LEVEL_WARNING,L"Error 0x%08x returned by ReportEvent", GetLastError());
	}
	DeregisterEventSource(hEventLog);
}

BOOL EIDRegisterEventSource()
{
	HKEY hKey = NULL;
	DWORD dwTypes = EVENTLOG_ERROR_TYPE | EVENTLOG_WARNING_TYPE | EVENTLOG_INFORMATION_TYPE;
	LONG lStatus = RegCreateKeyExW(HKEY_LOCAL_MACHINE, EID_EVENT_KEY, 0, NULL, 0, KEY_SET_VALUE, NULL, &hKey, NULL);
	if (ERROR_SUCCESS == lStatus)
	{
		lStatus = RegSetValueExW(hKey, L"EventMessageFile", 0, REG_EXPAND_SZ, (PBYTE) EID_EVENT_MESSAGE_FILE, (DWORD) sizeof(EID_EVENT_MESSAGE_FILE));
		if (ERROR_SUCCESS == lStatus)
		{
			lStatus = RegSetValueExW(hKey, L"TypesSupported", 0, REG_DWORD, (PBYTE) &dwTypes, sizeof(dwTypes));
		}
		RegCloseKey(hKey);
	}
	if (ERROR_SUCCESS != lStatus)
	{
		EIDCardLibraryTrace(WINEVENT_LEVEL_WARNING,L"Unable to register the event source 0x%08x", lStatus);
	}
	SetLastError(lStatus);
	return ERROR_SUCCESS == lStatus;
}

BOOL EIDUnRegisterEventSource()
{
	LONG lStatus = RegDeleteKeyW(HKEY_LOCAL_MACHINE, EID_EVENT_KEY);
	if (ERROR_FILE_NOT_FOUND == lStatus)
	{
		lStatus = ERROR_SUCCESS;
	}
	SetLastError(lStatus);
	return ERROR_SUCCESS == lStatus;
}
