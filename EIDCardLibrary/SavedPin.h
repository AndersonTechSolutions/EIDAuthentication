#pragma once

#include <stdint.h>
#include <stddef.h>
#include <string.h>

// A saved tap sign-in PIN field holds nothing, a legacy PIN, or a sealed PIN.
// Legacy: the UTF-16LE PIN without a terminator and without any NUL code unit.
// Sealed: a NUL code unit, format 1, then an RSA-2048 OAEP-SHA256 ciphertext.
// The leading NUL keeps the two forms disjoint.
constexpr size_t EnrollmentPinTextMaxBytes = 128;
constexpr size_t SealedPinHeaderSize = 4;
constexpr size_t SealedPinCiphertextSize = 256;
constexpr size_t SealedPinSize = SealedPinHeaderSize + SealedPinCiphertextSize;

enum class SavedPinForm { None, Legacy, Sealed, Invalid };

inline bool IsEnrollmentPin(const uint8_t* pin, size_t size)
{
	if (size > EnrollmentPinTextMaxBytes || size % 2 != 0)
		return false;
	for (size_t i = 0; i < size; i += 2)
	{
		if (!pin[i] && !pin[i + 1])
			return false;
	}
	return true;
}

inline SavedPinForm ClassifySavedPin(const uint8_t* field, size_t size)
{
	if (!size)
		return SavedPinForm::None;
	if (size == SealedPinSize)
	{
		const uint8_t header[SealedPinHeaderSize] = { 0, 0, 1, 0 };
		return memcmp(field, header, sizeof(header)) == 0 ? SavedPinForm::Sealed : SavedPinForm::Invalid;
	}
	return IsEnrollmentPin(field, size) ? SavedPinForm::Legacy : SavedPinForm::Invalid;
}

// Win32 result codes, so storage callers can return them as they are.
constexpr uint32_t SavedPinNotFound = 2;		// ERROR_FILE_NOT_FOUND
constexpr uint32_t SavedPinInvalid = 13;		// ERROR_INVALID_DATA
constexpr uint32_t SavedPinUnreadable = 6001;	// ERROR_DECRYPTION_FAILED
constexpr uint32_t SavedPinTpmMissing = 0x8028400F;	// TBS_E_TPM_NOT_FOUND

inline void WipeSavedPin(void* data, size_t size)
{
	volatile uint8_t* bytes = static_cast<volatile uint8_t*>(data);
	while (size--)
		*bytes++ = 0;
}

// The field to store: the sealed form, or the legacy form when there is no usable TPM.
struct SavedPinField
{
	uint8_t bytes[SealedPinSize];
	size_t size;
	bool sealed;

	~SavedPinField() { WipeSavedPin(bytes, sizeof(bytes)); }
};

// The ciphertext holds the slot scope (the account RID, 0 for the station PIN) and the PIN.
constexpr size_t SealedPinScopeSize = 4;
constexpr size_t SealedPinPlaintextMaxBytes = SealedPinScopeSize + EnrollmentPinTextMaxBytes;

// Tpm::Probe(bool* usable) clears usable only when the platform reports no TPM 2.0.
// Tpm::Seal(plain, size, ciphertext) opens or creates the key. Tpm::Unseal(ciphertext,
// plain, size) opens only an existing key and has room for SealedPinCiphertextSize bytes.
// Without a usable TPM a legacy PIN may replace only an absent or legacy PIN.
template<class Tpm>
uint32_t ProtectSavedPin(Tpm& tpm, uint32_t scope, const uint8_t* pin, size_t pinSize,
	SavedPinForm current, SavedPinField* field)
{
	field->size = 0;
	field->sealed = false;
	if (!pinSize || !IsEnrollmentPin(pin, pinSize))
		return SavedPinInvalid;
	bool usable = false;
	uint32_t error = tpm.Probe(&usable);
	if (error)
		return error;
	if (!usable)
	{
		if (current != SavedPinForm::None && current != SavedPinForm::Legacy)
			return SavedPinTpmMissing;
		memcpy(field->bytes, pin, pinSize);
		field->size = pinSize;
		return 0;
	}

	uint8_t plain[SealedPinPlaintextMaxBytes], check[SealedPinCiphertextSize];
	for (size_t i = 0; i < SealedPinScopeSize; ++i)
		plain[i] = static_cast<uint8_t>(scope >> (8 * i));
	memcpy(plain + SealedPinScopeSize, pin, pinSize);
	const size_t plainSize = SealedPinScopeSize + pinSize;
	size_t checkSize = 0;
	error = tpm.Seal(plain, plainSize, field->bytes + SealedPinHeaderSize);
	// Store only a ciphertext the key has just opened again.
	if (!error)
		error = tpm.Unseal(field->bytes + SealedPinHeaderSize, check, &checkSize);
	if (!error && (checkSize != plainSize || memcmp(check, plain, plainSize) != 0))
		error = SavedPinUnreadable;
	WipeSavedPin(plain, sizeof(plain));
	WipeSavedPin(check, sizeof(check));
	if (error)
	{
		WipeSavedPin(field->bytes, sizeof(field->bytes));
		return error;
	}
	const uint8_t header[SealedPinHeaderSize] = { 0, 0, 1, 0 };
	memcpy(field->bytes, header, sizeof(header));
	field->size = SealedPinSize;
	field->sealed = true;
	return 0;
}

// pin receives up to EnrollmentPinTextMaxBytes. A sealed PIN that does not open for this
// scope never reads as absent, so callers can't fall back to another PIN.
template<class Tpm>
uint32_t RevealSavedPin(Tpm& tpm, uint32_t scope, const uint8_t* field, size_t size,
	uint8_t* pin, size_t* pinSize)
{
	*pinSize = 0;
	switch (ClassifySavedPin(field, size))
	{
	case SavedPinForm::None:
		return SavedPinNotFound;
	case SavedPinForm::Invalid:
		return SavedPinInvalid;
	case SavedPinForm::Legacy:
		memcpy(pin, field, size);
		*pinSize = size;
		return 0;
	case SavedPinForm::Sealed:
		break;
	}

	uint8_t plain[SealedPinCiphertextSize];
	size_t plainSize = 0;
	uint32_t error = tpm.Unseal(field + SealedPinHeaderSize, plain, &plainSize);
	if (!error)
	{
		uint32_t sealedScope = 0;
		for (size_t i = 0; plainSize > SealedPinScopeSize && i < SealedPinScopeSize; ++i)
			sealedScope |= static_cast<uint32_t>(plain[i]) << (8 * i);
		const size_t textSize = plainSize - SealedPinScopeSize;
		if (plainSize <= SealedPinScopeSize || plainSize > SealedPinPlaintextMaxBytes ||
			sealedScope != scope || !IsEnrollmentPin(plain + SealedPinScopeSize, textSize))
			error = SavedPinUnreadable;
		else
		{
			memcpy(pin, plain + SealedPinScopeSize, textSize);
			*pinSize = textSize;
		}
	}
	WipeSavedPin(plain, sizeof(plain));
	return error == SavedPinNotFound ? SavedPinUnreadable : error;
}

// Migration: field receives the sealed form of a legacy PIN when the TPM is usable.
// Nothing is returned to store for an absent or sealed PIN, or without a usable TPM.
template<class Tpm>
uint32_t SealLegacyPin(Tpm& tpm, uint32_t scope, const uint8_t* stored, size_t size, SavedPinField* field)
{
	field->size = 0;
	field->sealed = false;
	const SavedPinForm form = ClassifySavedPin(stored, size);
	if (form == SavedPinForm::Invalid)
		return SavedPinInvalid;
	if (form != SavedPinForm::Legacy)
		return 0;
	const uint32_t error = ProtectSavedPin(tpm, scope, stored, size, form, field);
	if (!error && !field->sealed)
	{
		WipeSavedPin(field->bytes, sizeof(field->bytes));
		field->size = 0;
	}
	return error;
}
