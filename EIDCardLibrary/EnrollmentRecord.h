#pragma once

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include "SavedPin.h"

constexpr size_t EnrollmentRevisionSize = 16;
constexpr size_t EnrollmentRecordHeaderSize = 32;
constexpr size_t EnrollmentTransferHeaderSize = 64;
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

constexpr size_t EnrollmentRecoveryDigestSize = 32;
constexpr size_t EnrollmentRecoveryAuthorizationMaxBytes = 4096;
constexpr size_t EnrollmentRecoveryMaxBytes = EnrollmentRecoveryDigestSize + EnrollmentRecoveryAuthorizationMaxBytes;

struct EnrollmentRecordView
{
	const uint8_t* revision;
	const uint8_t* credential;
	size_t credentialSize;
	const uint8_t* pin;
	size_t pinSize;
	bool stale;
	const uint8_t* transferId;
	const uint8_t* activationRevision;
	const uint8_t* evidence;
	size_t evidenceSize;
};

inline bool IsEmptyEnrollmentRevision(const uint8_t* revision)
{
	const uint8_t empty[EnrollmentRevisionSize] = {};
	return memcmp(revision, empty, sizeof(empty)) == 0;
}

inline bool AwaitingEnrollmentActivation(const EnrollmentRecordView& record)
{
	return record.transferId && !record.activationRevision;
}

enum class TransferStatus { Missing, Waiting, PolicyDisabled, Active };

inline TransferStatus EnrollmentTransferStatus(const EnrollmentRecordView& record, const uint8_t* transferId,
	bool tapEnabled = true)
{
	if (!record.transferId || memcmp(record.transferId, transferId, EnrollmentRevisionSize) != 0)
		return TransferStatus::Missing;
	if (!tapEnabled)
		return TransferStatus::PolicyDisabled;
	if (!record.activationRevision || !record.pinSize || record.stale)
		return TransferStatus::Waiting;
	return TransferStatus::Active;
}

inline bool IsEnrollmentRecoveryEvidence(const uint8_t* evidence, size_t size)
{
	if (!evidence || size < EnrollmentRecoveryDigestSize + 2 || size > EnrollmentRecoveryMaxBytes)
		return false;
	const uint8_t* envelope = evidence + EnrollmentRecoveryDigestSize;
	return envelope[0] == '{' && evidence[size - 1] == '}' &&
		!memchr(envelope, 0, size - EnrollmentRecoveryDigestSize);
}

inline size_t EnrollmentRecordSize(size_t credentialSize, size_t pinSize, bool transferred = false,
	size_t evidenceSize = 0)
{
	if (credentialSize > EnrollmentRecordMaxBytes || pinSize > EnrollmentPinMaxBytes ||
		evidenceSize > EnrollmentRecoveryMaxBytes || (evidenceSize && !transferred))
		return 0;
	const size_t headerSize = transferred ? EnrollmentTransferHeaderSize : EnrollmentRecordHeaderSize;
	const size_t size = headerSize + credentialSize + (credentialSize % 2) + pinSize + evidenceSize + (evidenceSize % 2);
	return size <= EnrollmentRecordMaxBytes ? size : 0;
}

inline bool CanStageEnrollmentCredential(size_t credentialSize)
{
	// Reserve the full recovery envelope and a legacy PIN. A sealed PIN can use
	// an overflow slot if it does not fit inline.
	return credentialSize && EnrollmentRecordSize(credentialSize, EnrollmentPinTextMaxBytes,
		true, EnrollmentRecoveryMaxBytes) != 0;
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
	const bool recoverable = header[0] == 4;
	const bool transferred = header[0] == 3 || recoverable;
	const uint32_t credentialSize = header[2];
	const uint32_t pinSize = header[3];
	const size_t baseSize = EnrollmentRecordSize(credentialSize, pinSize, transferred);
	if ((!transferred && header[0] != 2) || (header[1] & ~(1U | EnrollmentPinReferenceFlag)) || !baseSize ||
		(recoverable ? size <= baseSize : size != baseSize) ||
		IsEmptyEnrollmentRevision(data + sizeof(header)))
		return false;

	const uint8_t* transferId = nullptr;
	const uint8_t* activationRevision = nullptr;
	const size_t credentialStart = transferred ? EnrollmentTransferHeaderSize : EnrollmentRecordHeaderSize;
	if (transferred)
	{
		transferId = data + EnrollmentRecordHeaderSize;
		const uint8_t* activation = transferId + EnrollmentRevisionSize;
		if (!credentialSize || IsEmptyEnrollmentRevision(transferId))
			return false;
		if (!IsEmptyEnrollmentRevision(activation))
		{
			if (!memcmp(activation, transferId, EnrollmentRevisionSize))
				return false;
			activationRevision = activation;
		}
		else if (pinSize)
			return false;
	}

	const size_t credentialEnd = credentialStart + credentialSize;
	if ((credentialSize % 2) && data[credentialEnd] != 0)
		return false;
	const uint8_t* pin = data + credentialEnd + credentialSize % 2;
	const bool referencesPin = (header[1] & EnrollmentPinReferenceFlag) != 0;
	if (!referencesPin && pinSize != SealedPinSize && !IsEnrollmentPinReference(pin, pinSize) &&
		ClassifySavedPin(pin, pinSize) == SavedPinForm::Invalid)
		return false;
	size_t evidenceSize = 0;
	if (recoverable)
	{
		// The JSON envelope ends with '}'. A trailing zero is the optional LSA alignment byte.
		evidenceSize = size - baseSize - (data[size - 1] == 0);
		if (!IsEnrollmentRecoveryEvidence(data + baseSize, evidenceSize) ||
			EnrollmentRecordSize(credentialSize, pinSize, true, evidenceSize) != size)
			return false;
	}

	record->revision = data + sizeof(header);
	record->credential = credentialSize ? data + credentialStart : nullptr;
	record->credentialSize = credentialSize;
	record->pin = pinSize ? pin : nullptr;
	record->pinSize = pinSize;
	record->stale = (header[1] & 1U) != 0;
	if (referencesPin && ReadEnrollmentPinReference(pin, pinSize) < 0)
	{
		record->pin = InvalidEnrollmentPinReference;
		record->pinSize = sizeof(InvalidEnrollmentPinReference);
	}
	record->transferId = transferId;
	record->activationRevision = activationRevision;
	record->evidence = recoverable ? data + baseSize : nullptr;
	record->evidenceSize = evidenceSize;
	return true;
}

inline void WriteEnrollmentRecord(uint8_t* data, const EnrollmentRecordView& record)
{
	uint32_t flags = record.stale ? 1U : 0U;
	if (IsEnrollmentPinReference(record.pin, record.pinSize))
		flags |= EnrollmentPinReferenceFlag;
	const uint32_t header[] = { record.evidenceSize ? 4U : (record.transferId ? 3U : 2U), flags,
		static_cast<uint32_t>(record.credentialSize), static_cast<uint32_t>(record.pinSize) };
	memcpy(data, header, sizeof(header));
	memcpy(data + sizeof(header), record.revision, EnrollmentRevisionSize);
	uint8_t* payload = data + EnrollmentRecordHeaderSize;
	if (record.transferId)
	{
		memcpy(payload, record.transferId, EnrollmentRevisionSize);
		payload += EnrollmentRevisionSize;
		if (record.activationRevision)
			memcpy(payload, record.activationRevision, EnrollmentRevisionSize);
		else
			memset(payload, 0, EnrollmentRevisionSize);
		payload += EnrollmentRevisionSize;
	}
	if (record.credentialSize)
		memcpy(payload, record.credential, record.credentialSize);
	if (record.credentialSize % 2)
		payload[record.credentialSize] = 0;
	payload += record.credentialSize + record.credentialSize % 2;
	if (record.pinSize)
		memcpy(payload, record.pin, record.pinSize);
	if (record.evidenceSize)
	{
		payload += record.pinSize;
		memcpy(payload, record.evidence, record.evidenceSize);
		if (record.evidenceSize % 2)
			payload[record.evidenceSize] = 0;
	}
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

template<class Result, class Store, class Replay>
Result CompareAndStageEnrollment(const EnrollmentRecordView& current, const uint8_t* expectedRevision,
	EnrollmentRecordView candidate, Result conflict, Result occupied, Store store, Replay replay)
{
	if (current.transferId && current.evidenceSize && candidate.evidence &&
		current.evidenceSize == candidate.evidenceSize &&
		!memcmp(current.evidence, candidate.evidence, current.evidenceSize))
		return replay(current.transferId);

	return CompareAndCommitEnrollment(current, expectedRevision, candidate, conflict,
		[&](const EnrollmentRecordView& replacement) -> Result
		{
			if (current.credentialSize && !AwaitingEnrollmentActivation(current))
				return occupied;
			return store(replacement);
		});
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
