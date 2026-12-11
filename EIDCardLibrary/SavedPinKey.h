#pragma once

#include <windows.h>
#include <ncrypt.h>
#include <stdint.h>

// The RSA-2048 machine key of the Microsoft Platform Crypto Provider that seals saved
// PINs (the Tpm operations of SavedPin.h). The TPM never releases its private part.
// SYSTEM and administrators can use it, so it protects against offline copies only.
class SavedPinKey
{
public:
	explicit SavedPinKey(PCWSTR name = L"EIDAuthentication Saved PIN") : Name(name), Provider(0), Key(0) {}
	~SavedPinKey();
	SavedPinKey(const SavedPinKey&) = delete;
	SavedPinKey& operator=(const SavedPinKey&) = delete;

	uint32_t Probe(bool* usable);
	uint32_t Seal(const uint8_t* plain, size_t size, uint8_t* ciphertext);
	uint32_t Unseal(const uint8_t* ciphertext, uint8_t* plain, size_t* size);

private:
	SECURITY_STATUS Open(bool create);

	PCWSTR Name;
	NCRYPT_PROV_HANDLE Provider;
	NCRYPT_KEY_HANDLE Key;
};
