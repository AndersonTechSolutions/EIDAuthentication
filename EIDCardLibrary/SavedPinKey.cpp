#include <windows.h>
#include <ncrypt.h>
#include <tbs.h>

#include "SavedPin.h"
#include "SavedPinKey.h"

#pragma comment(lib, "Ncrypt.lib")
#pragma comment(lib, "Tbs.lib")

namespace
{
	const DWORD OpenFlags = NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG;
	const DWORD PaddingFlags = NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG;
}

SavedPinKey::~SavedPinKey()
{
	if (Key)
		NCryptFreeObject(Key);
	if (Provider)
		NCryptFreeObject(Provider);
}

// Only Windows reporting no TPM, or a TPM 1.2 (no OAEP-SHA256), clears usable.
uint32_t SavedPinKey::Probe(bool* usable)
{
	*usable = false;
	TPM_DEVICE_INFO info = {};
	info.structVersion = TPM_VERSION_20;
	const TBS_RESULT result = Tbsi_GetDeviceInfo(sizeof(info), &info);
	if (result == static_cast<TBS_RESULT>(TBS_E_TPM_NOT_FOUND))
		return ERROR_SUCCESS;
	if (result != TBS_SUCCESS)
		return result;
	*usable = info.tpmVersion == TPM_VERSION_20;
	return ERROR_SUCCESS;
}

SECURITY_STATUS SavedPinKey::Open(bool create)
{
	if (Key)
		return ERROR_SUCCESS;
	SECURITY_STATUS status = ERROR_SUCCESS;
	if (!Provider)
		status = NCryptOpenStorageProvider(&Provider, MS_PLATFORM_CRYPTO_PROVIDER, 0);
	if (status != ERROR_SUCCESS)
	{
		Provider = 0;
		return status;
	}
	status = NCryptOpenKey(Provider, &Key, Name, 0, OpenFlags);
	if (status == NTE_BAD_KEYSET && create)
	{
		Key = 0;
		DWORD bits = 2048;
		status = NCryptCreatePersistedKey(Provider, &Key, BCRYPT_RSA_ALGORITHM, Name, 0, NCRYPT_MACHINE_KEY_FLAG);
		if (status == ERROR_SUCCESS)
			status = NCryptSetProperty(Key, NCRYPT_LENGTH_PROPERTY, reinterpret_cast<PBYTE>(&bits), sizeof(bits), 0);
		if (status == ERROR_SUCCESS)
			status = NCryptFinalizeKey(Key, NCRYPT_SILENT_FLAG);
		if (status != ERROR_SUCCESS && Key)
			NCryptFreeObject(Key);
		// Another process created the key first.
		if (status == NTE_EXISTS)
			status = NCryptOpenKey(Provider, &Key, Name, 0, OpenFlags);
	}
	if (status != ERROR_SUCCESS)
		Key = 0;
	return status;
}

uint32_t SavedPinKey::Seal(const uint8_t* plain, size_t size, uint8_t* ciphertext)
{
	SECURITY_STATUS status = Open(true);
	if (status != ERROR_SUCCESS)
		return static_cast<uint32_t>(status);
	BCRYPT_OAEP_PADDING_INFO padding = { BCRYPT_SHA256_ALGORITHM, NULL, 0 };
	DWORD written = 0;
	status = NCryptEncrypt(Key, const_cast<PBYTE>(plain), static_cast<DWORD>(size), &padding,
		ciphertext, static_cast<DWORD>(SealedPinCiphertextSize), &written, PaddingFlags);
	// A key of another size under this name can't make the fixed-size envelope.
	if (status == ERROR_SUCCESS && written != SealedPinCiphertextSize)
		status = NTE_BAD_KEY;
	return static_cast<uint32_t>(status);
}

uint32_t SavedPinKey::Unseal(const uint8_t* ciphertext, uint8_t* plain, size_t* size)
{
	*size = 0;
	SECURITY_STATUS status = Open(false);
	if (status != ERROR_SUCCESS)
		return static_cast<uint32_t>(status);
	BCRYPT_OAEP_PADDING_INFO padding = { BCRYPT_SHA256_ALGORITHM, NULL, 0 };
	DWORD read = 0;
	status = NCryptDecrypt(Key, const_cast<PBYTE>(ciphertext), static_cast<DWORD>(SealedPinCiphertextSize),
		&padding, plain, static_cast<DWORD>(SealedPinCiphertextSize), &read, PaddingFlags);
	if (status == ERROR_SUCCESS)
		*size = read;
	return static_cast<uint32_t>(status);
}
