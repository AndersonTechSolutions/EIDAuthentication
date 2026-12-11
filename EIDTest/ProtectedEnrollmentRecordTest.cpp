// Run with c++ -std=c++11 -Wall -Wextra -Werror EIDTest/ProtectedEnrollmentRecordTest.cpp.
#include "../EIDCardLibrary/EnrollmentRecord.h"

#include <cassert>
#include <cstring>

int main()
{
    // Version, stale flag, sizes, revision, credential (odd length), alignment byte, UTF-16 PIN.
    const uint8_t record[] = {
        2, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0,
        0x23, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0xb1, 0xcc, 0xe5, 0, '1', 0, '7', 0,
    };
    EnrollmentRecordView view = {};
    assert(ReadEnrollmentRecord(record, sizeof(record), &view));
    assert(view.stale && view.credentialSize == 3 && view.pinSize == 4);
    assert(view.revision[0] == 0x23);
    assert(std::memcmp(view.credential, "\xb1\xcc\xe5", 3) == 0);
    assert(std::memcmp(view.pin, "1\0" "7\0", 4) == 0);

    // Truncation, trailing data, unknown version or flag, oversized lengths, a zero
    // revision, nonzero alignment, and embedded NULs must never expose either secret.
    for (size_t size = 0; size < sizeof(record); ++size)
        assert(!ReadEnrollmentRecord(record, size, &view));
    uint8_t invalid[sizeof(record) + 2] = {};
    std::memcpy(invalid, record, sizeof(record));
    assert(!ReadEnrollmentRecord(invalid, sizeof(invalid), &view));
    const size_t invalidOffsets[] = { 0, 4, 8, 12, 16, 35, 36 };
    const uint8_t invalidValues[] = { 3, 3, 0xff, 3, 0, 1, 0 };
    for (size_t i = 0; i < sizeof(invalidOffsets) / sizeof(invalidOffsets[0]); ++i)
    {
        std::memcpy(invalid, record, sizeof(record));
        invalid[invalidOffsets[i]] = invalidValues[i];
        assert(!ReadEnrollmentRecord(invalid, sizeof(record), &view));
        assert(!view.credential && !view.pin);
    }

    const uint8_t deleted[] = {
        2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0x61, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    };
    assert(ReadEnrollmentRecord(deleted, sizeof(deleted), &view));
    assert(!view.stale && view.credentialSize == 0 && view.pinSize == 0);
    assert(view.revision[0] == 0x61);

    const uint8_t candidateCredential[] = { 0xa1, 0xa2 };
    const uint8_t candidatePin[] = { '4', 0, '2', 0 };
    const uint8_t nextRevision[16] = { 0x58 };
    EnrollmentRecordView candidate = {
        nullptr, candidateCredential, sizeof(candidateCredential),
        candidatePin, sizeof(candidatePin), true
    };
    assert(ReadEnrollmentRecord(record, sizeof(record), &view));
    uint8_t persisted[sizeof(record)];
    std::memcpy(persisted, record, sizeof(record));
    const unsigned conflict = 1306, ioFailure = 1117;
    unsigned attempts = 0;
    bool failStorage = true;
    const auto persist = [&](EnrollmentRecordView next) -> unsigned
    {
        ++attempts;
        assert(!next.stale);
        assert(next.revision[0] == 0x23);
        next.revision = nextRevision;
        uint8_t staged[sizeof(record)] = {};
        assert(EnrollmentRecordSize(next.credentialSize, next.pinSize) == 38);
        WriteEnrollmentRecord(staged, next);
        if (failStorage)
            return ioFailure;
        std::memcpy(persisted, staged, sizeof(staged));
        return 0;
    };
    assert(CompareAndCommitEnrollment(view, nextRevision, candidate, conflict, persist) == conflict);
    assert(attempts == 0 && std::memcmp(persisted, record, sizeof(record)) == 0);
    assert(CompareAndCommitEnrollment(view, view.revision, candidate, conflict, persist) == ioFailure);
    assert(attempts == 1 && std::memcmp(persisted, record, sizeof(record)) == 0);
    failStorage = false;
    assert(CompareAndCommitEnrollment(view, view.revision, candidate, conflict, persist) == 0);
    assert(attempts == 2);
    assert(ReadEnrollmentRecord(persisted, 38, &view));
    assert(view.revision[0] == 0x58 && !view.stale);
    assert(view.credentialSize == 2 && memcmp(view.credential, candidateCredential, 2) == 0);
    assert(view.pinSize == 4 && memcmp(view.pin, candidatePin, 4) == 0);

    const uint8_t emptyRevision[16] = {};
    assert(CompareAndCommitEnrollment(view, emptyRevision, candidate, conflict, persist) == conflict);
    assert(attempts == 2);
    const auto persistNew = [](const EnrollmentRecordView& next) -> unsigned
    {
        assert(!next.revision && !next.stale);
        return 0;
    };
    const EnrollmentRecordView absent = {};
    assert(CompareAndCommitEnrollment(absent, nextRevision, candidate, conflict, persistNew) == conflict);
    assert(CompareAndCommitEnrollment(absent, emptyRevision, candidate, conflict, persistNew) == 0);

    // The PIN field also holds a sealed PIN. The largest credential leaves room for one.
    uint8_t sealedRecord[EnrollmentRecordHeaderSize + 2 + SealedPinSize] = { 2, 0, 0, 0, 0, 0, 0, 0, 2 };
    sealedRecord[12] = static_cast<uint8_t>(SealedPinSize);
    sealedRecord[13] = static_cast<uint8_t>(SealedPinSize >> 8);
    sealedRecord[16] = 0x44;
    std::memcpy(sealedRecord + EnrollmentRecordHeaderSize, candidateCredential, sizeof(candidateCredential));
    const uint8_t sealedHeader[] = { 0, 0, 1, 0 };
    std::memcpy(sealedRecord + EnrollmentRecordHeaderSize + 2, sealedHeader, sizeof(sealedHeader));
    assert(ReadEnrollmentRecord(sealedRecord, sizeof(sealedRecord), &view));
    assert(view.pinSize == SealedPinSize && ClassifySavedPin(view.pin, view.pinSize) == SavedPinForm::Sealed);
    sealedRecord[EnrollmentRecordHeaderSize + 4] = 2;
    assert(ReadEnrollmentRecord(sealedRecord, sizeof(sealedRecord), &view));
    assert(view.credentialSize == 2 && ClassifySavedPin(view.pin, view.pinSize) == SavedPinForm::Invalid);

    // A maximum-size legacy import can store a sealed PIN indirectly without
    // shrinking its credential or changing its revision size.
    uint8_t reference[EnrollmentPinReferenceSize] = {};
    WriteEnrollmentPinReference(reference, 1);
    assert(ReadEnrollmentPinReference(reference, sizeof(reference)) == 1);
    assert(ReadEnrollmentPinReference(reference, sizeof(reference) - 1) == -1);
    assert(EnrollmentRecordSize(65374, sizeof(reference)));
    assert(!EnrollmentRecordSize(65374, SealedPinSize));
    uint8_t referenced[EnrollmentRecordHeaderSize + sizeof(candidateCredential) + sizeof(reference)] = {};
    EnrollmentRecordView large = { nextRevision, candidateCredential, sizeof(candidateCredential),
        reference, sizeof(reference), false };
    WriteEnrollmentRecord(referenced, large);
    assert(ReadEnrollmentRecord(referenced, sizeof(referenced), &view));
    assert(ReadEnrollmentPinReference(view.pin, view.pinSize) == 1);
    referenced[EnrollmentRecordHeaderSize + sizeof(candidateCredential)] ^= 1;
    assert(ReadEnrollmentRecord(referenced, sizeof(referenced), &view));
    assert(view.credentialSize == sizeof(candidateCredential));
    assert(ClassifySavedPin(view.pin, view.pinSize) == SavedPinForm::Invalid);
    assert(EnrollmentRecordSize(65242, EnrollmentPinMaxBytes) == EnrollmentRecordMaxBytes);
    assert(!EnrollmentRecordSize(65243, EnrollmentPinMaxBytes));
    assert(!EnrollmentRecordSize(2, EnrollmentPinMaxBytes + 2));

    const uint8_t sequence[] = { 0x30, 2, 5, 0 };
    assert(IsSingleDerSequence(sequence, sizeof(sequence)));
    assert(!IsSingleDerSequence(sequence, sizeof(sequence) - 1));
    const uint8_t extra[] = { 0x30, 2, 5, 0, 0 };
    assert(!IsSingleDerSequence(extra, sizeof(extra)));
    const uint8_t indefinite[] = { 0x30, 0x80, 0, 0 };
    assert(!IsSingleDerSequence(indefinite, sizeof(indefinite)));
    const uint8_t nonMinimal[] = { 0x30, 0x81, 2, 5, 0 };
    assert(!IsSingleDerSequence(nonMinimal, sizeof(nonMinimal)));
}
