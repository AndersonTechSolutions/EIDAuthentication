#pragma once

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include "SavedPin.h"

constexpr size_t EnrollmentRevisionSize = 16;
constexpr size_t EnrollmentRecordHeaderSize = 32;
constexpr size_t EnrollmentRecordMaxBytes = 0xfffe;
// The stored PIN field: a legacy PIN or a sealed PIN, never more.
constexpr size_t EnrollmentPinMaxBytes = SealedPinSize;
static_assert(EnrollmentPinMaxBytes >= EnrollmentPinTextMaxBytes, "a legacy PIN must fit the field");

constexpr size_t EnrollmentPinReferenceSize = 4;
constexpr uint32_t EnrollmentPinReferenceFlag = 4;
constexpr uint8_t InvalidEnrollmentPinReference[EnrollmentPinReferenceSize] = { 0, 0, 2, 0xff };

inline bool IsEnrollmentPinReference(const uint8_t* pin, size_t size)
{
	return size == EnrollmentPinReferenceSize && memcmp(pin, InvalidEnrollmentPinReference, 3) == 0;
}

inline int ReadEnrollmentPinReference(const uint8_t* pin, size_t size)
{
	if (!IsEnrollmentPinReference(pin, size))
		return -1;
	return pin[3] == 0x55 ? 0 : pin[3] == 0xaa ? 1 : -1;
}

inline void WriteEnrollmentPinReference(uint8_t* pin, int slot)
{
	memcpy(pin, InvalidEnrollmentPinReference, EnrollmentPinReferenceSize);
	pin[3] = slot ? 0xaa : 0x55;
}

struct EnrollmentRecordView
{
	const uint8_t* revision;
	const uint8_t* credential;
	size_t credentialSize;
	const uint8_t* pin;
	size_t pinSize;
	bool stale;
};

inline bool IsEmptyEnrollmentRevision(const uint8_t* revision)
{
	const uint8_t empty[EnrollmentRevisionSize] = {};
	return memcmp(revision, empty, sizeof(empty)) == 0;
}

inline size_t EnrollmentRecordSize(size_t credentialSize, size_t pinSize)
{
	if (credentialSize > EnrollmentRecordMaxBytes || pinSize > EnrollmentPinMaxBytes)
		return 0;
	const size_t size = EnrollmentRecordHeaderSize + credentialSize + (credentialSize % 2) + pinSize;
	return size <= EnrollmentRecordMaxBytes ? size : 0;
}

inline bool ReadEnrollmentRecord(const uint8_t* data, size_t size, EnrollmentRecordView* record)
{
	*record = {};
	if (!data || size < EnrollmentRecordHeaderSize || size > EnrollmentRecordMaxBytes)
		return false;

	// The persisted fields are fixed-width, little-endian. Sizes must fit the LSA value
	// even on a 32-bit build. The PIN field holds a legacy or a sealed PIN (SavedPin.h).
	uint32_t header[4];
	memcpy(header, data, sizeof(header));
	const uint32_t credentialSize = header[2];
	const uint32_t pinSize = header[3];
	if (header[0] != 2 || (header[1] & ~(1U | EnrollmentPinReferenceFlag)) ||
		EnrollmentRecordSize(credentialSize, pinSize) != size ||
		IsEmptyEnrollmentRevision(data + sizeof(header)))
		return false;

	const size_t credentialEnd = EnrollmentRecordHeaderSize + credentialSize;
	if ((credentialSize % 2) && data[credentialEnd] != 0)
		return false;
	const uint8_t* pin = data + credentialEnd + credentialSize % 2;
	const bool referencesPin = (header[1] & EnrollmentPinReferenceFlag) != 0;
	if (!referencesPin && pinSize != SealedPinSize && !IsEnrollmentPinReference(pin, pinSize) &&
		ClassifySavedPin(pin, pinSize) == SavedPinForm::Invalid)
		return false;

	record->revision = data + sizeof(header);
	record->credential = credentialSize ? data + EnrollmentRecordHeaderSize : nullptr;
	record->credentialSize = credentialSize;
	record->pin = pinSize ? pin : nullptr;
	record->pinSize = pinSize;
	record->stale = (header[1] & 1U) != 0;
	if (referencesPin && ReadEnrollmentPinReference(pin, pinSize) < 0)
	{
		record->pin = InvalidEnrollmentPinReference;
		record->pinSize = sizeof(InvalidEnrollmentPinReference);
	}
	return true;
}

inline void WriteEnrollmentRecord(uint8_t* data, const EnrollmentRecordView& record)
{
	uint32_t flags = record.stale ? 1U : 0U;
	if (IsEnrollmentPinReference(record.pin, record.pinSize))
		flags |= EnrollmentPinReferenceFlag;
	const uint32_t header[] = { 2, flags, static_cast<uint32_t>(record.credentialSize),
		static_cast<uint32_t>(record.pinSize) };
	memcpy(data, header, sizeof(header));
	memcpy(data + sizeof(header), record.revision, EnrollmentRevisionSize);
	uint8_t* payload = data + EnrollmentRecordHeaderSize;
	if (record.credentialSize)
		memcpy(payload, record.credential, record.credentialSize);
	if (record.credentialSize % 2)
		payload[record.credentialSize] = 0;
	if (record.pinSize)
		memcpy(payload + record.credentialSize + record.credentialSize % 2, record.pin, record.pinSize);
}

// The caller holds the writer lock and checks whether a missing record is
// eligible. The comparison never changes the stored snapshot.
template<class Result, class Store>
Result CompareAndCommitEnrollment(const EnrollmentRecordView& current, const uint8_t* expectedRevision,
	EnrollmentRecordView candidate, Result conflict, Store store)
{
	if (current.revision ? memcmp(current.revision, expectedRevision, EnrollmentRevisionSize) != 0 :
		!IsEmptyEnrollmentRevision(expectedRevision))
		return conflict;
	candidate.revision = current.revision;
	candidate.stale = false;
	return store(candidate);
}

inline bool IsSingleDerSequence(const uint8_t* bytes, size_t size)
{
	if (size < 2 || bytes[0] != 0x30)
		return false;
	size_t length = bytes[1];
	size_t headerSize = 2;
	if (length & 0x80)
	{
		const size_t count = length & 0x7f;
		// A credential can contain at most a 16-bit certificate length.
		if (!count || count > 2 || size < 2 + count || !bytes[2])
			return false;
		length = 0;
		for (size_t i = 0; i < count; ++i)
			length = (length << 8) | bytes[headerSize++];
		if (length < 128)
			return false;
	}
	return length == size - headerSize;
}
