// Run with c++ -std=c++11 -Wall -Wextra -Werror EIDTest/ProtectedEnrollmentRecordTest.cpp.
#include "../EIDCardLibrary/EnrollmentRecord.h"

#include <cassert>
#include <cstring>

int main()
{
    // A size that can stage with zero PIN bytes must still leave room for activation.
    assert(EnrollmentRecordSize(65374, 0, true) > 0);
    assert(EnrollmentRecordSize(65374, EnrollmentPinMaxBytes, true) == 0);
    assert(CanStageEnrollmentCredential(65341));
    assert(CanStageEnrollmentCredential(65342));
    assert(!CanStageEnrollmentCredential(65343));
    assert(!CanStageEnrollmentCredential(65344));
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
        candidatePin, sizeof(candidatePin), true, nullptr, nullptr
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

    // Version 3 adds the transfer ID and a separate successful activation revision.
    uint8_t staged[68] = {3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0};
    staged[16] = 0x35;
    staged[32] = 0x35;
    std::memcpy(staged + 64, candidateCredential, sizeof(candidateCredential));
    assert(ReadEnrollmentRecord(staged, sizeof(staged), &view));
    assert(!view.pin && view.pinSize == 0 && view.credentialSize == 3);
    assert(AwaitingEnrollmentActivation(view));
    assert(view.transferId[0] == 0x35 && !view.activationRevision);
    const uint8_t stageId[EnrollmentRevisionSize] = { 0x35 };
    assert(EnrollmentTransferStatus(view, stageId) == TransferStatus::Waiting);
    assert(EnrollmentTransferStatus(view, nextRevision) == TransferStatus::Missing);
    assert(EnrollmentTransferStatus(absent, stageId) == TransferStatus::Missing);

    // An abandoned stage can be replaced at the inspected revision. An old
    // authorization must fail before it gets to the store.
    const EnrollmentRecordView pendingCandidate = {
        nullptr, candidateCredential, sizeof(candidateCredential), nullptr, 0, false, nullptr, nullptr
    };
    unsigned stageWrites = 0;
    const auto stageStore = [&](const EnrollmentRecordView& replacement) -> unsigned
    {
        assert(replacement.revision[0] == stageId[0] && !replacement.pinSize && !replacement.stale);
        ++stageWrites;
        return 0;
    };
    const unsigned occupied = 183;
    EnrollmentRecordView local = {};
    assert(ReadEnrollmentRecord(record, sizeof(record), &local));
    assert(CompareAndStageEnrollment(local, local.revision, pendingCandidate, conflict, occupied, stageStore) == occupied);
    assert(CompareAndStageEnrollment(view, nextRevision, pendingCandidate, conflict, occupied, stageStore) == conflict);
    assert(CompareAndStageEnrollment(view, view.revision, pendingCandidate, conflict, occupied, stageStore) == 0);
    assert(stageWrites == 1);
    staged[32] = 0;
    assert(!ReadEnrollmentRecord(staged, sizeof(staged), &view));
    staged[32] = 0x35;
    staged[48] = 0x35;
    assert(!ReadEnrollmentRecord(staged, sizeof(staged), &view));

    const uint8_t activatedAt[EnrollmentRevisionSize] = { 0x42 };
    candidate.revision = nextRevision;
    candidate.stale = false;
    candidate.transferId = stageId;
    candidate.activationRevision = activatedAt;
    const size_t activatedSize = EnrollmentRecordSize(candidate.credentialSize, candidate.pinSize, true);
    uint8_t activated[72] = {};
    WriteEnrollmentRecord(activated, candidate);
    assert(ReadEnrollmentRecord(activated, activatedSize, &view));
    assert(!AwaitingEnrollmentActivation(view));
    assert(view.transferId[0] == 0x35 && view.activationRevision[0] == 0x42 && view.revision[0] == 0x58);
    assert(view.pinSize == sizeof(candidatePin) && view.credentialSize == sizeof(candidateCredential));
    assert(EnrollmentTransferStatus(view, stageId) == TransferStatus::Active);
    assert(CompareAndStageEnrollment(view, view.revision, pendingCandidate, conflict, occupied, stageStore) == occupied);
    assert(stageWrites == 1);

    // Clearing a PIN or marking the password stale must not replay old
    // activation evidence or allow a stage to overwrite the activated record.
    candidate.pin = nullptr;
    candidate.pinSize = 0;
    WriteEnrollmentRecord(activated, candidate);
    assert(ReadEnrollmentRecord(activated, EnrollmentRecordSize(candidate.credentialSize, 0, true), &view));
    assert(EnrollmentTransferStatus(view, stageId) == TransferStatus::Waiting);
    assert(CompareAndStageEnrollment(view, view.revision, pendingCandidate, conflict, occupied, stageStore) == occupied);
    candidate.pin = candidatePin;
    candidate.pinSize = sizeof(candidatePin);
    candidate.stale = true;
    WriteEnrollmentRecord(activated, candidate);
    assert(ReadEnrollmentRecord(activated, activatedSize, &view));
    assert(EnrollmentTransferStatus(view, stageId) == TransferStatus::Waiting);
    assert(CompareAndStageEnrollment(view, view.revision, pendingCandidate, conflict, occupied, stageStore) == occupied);
    assert(stageWrites == 1);
    memset(activated + 48, 0, EnrollmentRevisionSize);
    assert(!ReadEnrollmentRecord(activated, activatedSize, &view));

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
