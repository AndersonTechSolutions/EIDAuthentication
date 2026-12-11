#pragma once

#include <windows.h>
#include <ntsecapi.h>
#include <string.h>

// MS-LSAD defines LsarSetSecret with independent current and previous values.
// The Win32 exports are not declared by the SDK.
template<class Function>
Function LsaSecretExport(const char* name)
{
	const FARPROC address = GetProcAddress(GetModuleHandleW(L"advapi32.dll"), name);
	Function function = nullptr;
	static_assert(sizeof(function) == sizeof(address), "Windows function pointer widths must match");
	memcpy(&function, &address, sizeof(function));
	return function;
}

using OpenLsaSecret = NTSTATUS (NTAPI*)(LSA_HANDLE, PLSA_UNICODE_STRING, ACCESS_MASK, PLSA_HANDLE);

inline NTSTATUS ReplaceLsaSecretAndHistory(LSA_HANDLE policy, PLSA_UNICODE_STRING name, PLSA_UNICODE_STRING value)
{
	using SetSecret = NTSTATUS (NTAPI*)(LSA_HANDLE, PLSA_UNICODE_STRING, PLSA_UNICODE_STRING);
	constexpr NTSTATUS NameNotFound = static_cast<NTSTATUS>(0xC0000034);
	constexpr NTSTATUS ProcedureNotFound = static_cast<NTSTATUS>(0xC000007A);
	constexpr ACCESS_MASK SetValue = 1;

	const auto open = LsaSecretExport<OpenLsaSecret>("LsaOpenSecret");
	const auto set = LsaSecretExport<SetSecret>("LsaSetSecret");
	if (!open || !set)
		return ProcedureNotFound;
	LSA_HANDLE secret = nullptr;
	NTSTATUS status = open(policy, name, SetValue, &secret);
	if (status == NameNotFound)
		return LsaStorePrivateData(policy, name, value);
	if (!status)
	{
		status = set(secret, value, value);
		LsaClose(secret);
	}
	return status;
}
