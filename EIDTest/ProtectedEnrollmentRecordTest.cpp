// Run with c++ -std=c++11 -Wall -Wextra -Werror EIDTest/ProtectedEnrollmentRecordTest.cpp.
#include "../EIDCardLibrary/EnrollmentRecord.h"

#include <cassert>
#include <cstring>

int main()
{
    // A size that can stage with zero PIN bytes must still leave room for activation.
    assert(EnrollmentRecordSize(65374, 0, true) > 0);
    assert(EnrollmentRecordSize(65374, EnrollmentPinMaxBytes, true) == 0);
    assert(CanStageEnrollmentCredential(61213));
    assert(CanStageEnrollmentCredential(61214));
    assert(!CanStageEnrollmentCredential(61215));
    assert(!CanStageEnrollmentCredential(61216));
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
        candidatePin, sizeof(candidatePin), true, nullptr, nullptr, nullptr, 0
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
        reference, sizeof(reference), false, nullptr, nullptr, nullptr, 0 };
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
    // Tap policy can stop activation before the employee's first PIN sign-in.
    assert(EnrollmentTransferStatus(view, stageId, false) == TransferStatus::PolicyDisabled);
    assert(EnrollmentTransferStatus(view, nextRevision, false) == TransferStatus::Missing);
    assert(EnrollmentTransferStatus(absent, stageId) == TransferStatus::Missing);

    // An abandoned stage can be replaced at the inspected revision. An old
    // authorization must fail before it gets to the store.
    const EnrollmentRecordView pendingCandidate = {
        nullptr, candidateCredential, sizeof(candidateCredential), nullptr, 0, false, nullptr, nullptr, nullptr, 0
    };
    unsigned stageWrites = 0;
    const auto stageStore = [&](const EnrollmentRecordView& replacement) -> unsigned
    {
        assert(replacement.revision[0] == stageId[0] && !replacement.pinSize && !replacement.stale);
        ++stageWrites;
        return 0;
    };
    const unsigned occupied = 183;
    const auto unexpectedReplay = [](const uint8_t*) -> unsigned { assert(false); return 0; };
    EnrollmentRecordView local = {};
    assert(ReadEnrollmentRecord(record, sizeof(record), &local));
    assert(CompareAndStageEnrollment(local, local.revision, pendingCandidate, conflict, occupied, stageStore, unexpectedReplay) == occupied);
    assert(CompareAndStageEnrollment(view, nextRevision, pendingCandidate, conflict, occupied, stageStore, unexpectedReplay) == conflict);
    assert(CompareAndStageEnrollment(view, view.revision, pendingCandidate, conflict, occupied, stageStore, unexpectedReplay) == 0);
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
    assert(CompareAndStageEnrollment(view, view.revision, pendingCandidate, conflict, occupied, stageStore, unexpectedReplay) == occupied);
    assert(stageWrites == 1);

    // Clearing a PIN or marking the password stale must not replay old
    // activation evidence or allow a stage to overwrite the activated record.
    candidate.pin = nullptr;
    candidate.pinSize = 0;
    WriteEnrollmentRecord(activated, candidate);
    assert(ReadEnrollmentRecord(activated, EnrollmentRecordSize(candidate.credentialSize, 0, true), &view));
    assert(EnrollmentTransferStatus(view, stageId) == TransferStatus::Waiting);
    assert(CompareAndStageEnrollment(view, view.revision, pendingCandidate, conflict, occupied, stageStore, unexpectedReplay) == occupied);
    candidate.pin = candidatePin;
    candidate.pinSize = sizeof(candidatePin);
    candidate.stale = true;
    WriteEnrollmentRecord(activated, candidate);
    assert(ReadEnrollmentRecord(activated, activatedSize, &view));
    assert(EnrollmentTransferStatus(view, stageId) == TransferStatus::Waiting);
    assert(CompareAndStageEnrollment(view, view.revision, pendingCandidate, conflict, occupied, stageStore, unexpectedReplay) == occupied);
    assert(stageWrites == 1);
    memset(activated + 48, 0, EnrollmentRevisionSize);
    assert(!ReadEnrollmentRecord(activated, activatedSize, &view));

    // Drop the first reply after the write, then inspect only the persisted bytes.
    uint8_t evidence[EnrollmentRecoveryDigestSize + 3] = {};
    evidence[0] = 0x76;
    memcpy(evidence + EnrollmentRecoveryDigestSize, "{ }", 3);
    EnrollmentRecordView recoverable = pendingCandidate;
    recoverable.evidence = evidence;
    recoverable.evidenceSize = sizeof(evidence);
    assert(EnrollmentTransferStatus(candidate, stageId, true) == TransferStatus::Waiting);
    assert(EnrollmentTransferStatus(candidate, stageId, false) == TransferStatus::PolicyDisabled);
    uint8_t snapshot[160] = {};
    unsigned recoveryWrites = 0;
    const auto stageRecovery = [&](EnrollmentRecordView next) -> unsigned
    {
        next.revision = stageId;
        next.transferId = stageId;
        ++recoveryWrites;
        WriteEnrollmentRecord(snapshot, next);
        return ioFailure; // successful write followed by loss of the reply
    };
    const auto replayRecovery = [&](const uint8_t* storedId) -> unsigned
    {
        assert(!memcmp(storedId, stageId, EnrollmentRevisionSize));
        return 0;
    };
    assert(CompareAndStageEnrollment(absent, emptyRevision, recoverable, conflict, occupied,
        stageRecovery, replayRecovery) == ioFailure);
    const size_t pendingSize = EnrollmentRecordSize(recoverable.credentialSize, 0, true, sizeof(evidence));
    EnrollmentRecordView recovered = {};
    assert(ReadEnrollmentRecord(snapshot, pendingSize, &recovered));
    assert(recovered.evidenceSize == sizeof(evidence)
        && memcmp(recovered.evidence, evidence, sizeof(evidence)) == 0);
    assert(CompareAndStageEnrollment(recovered, emptyRevision, recoverable, conflict, occupied,
        stageRecovery, replayRecovery) == 0);
    evidence[0] ^= 1;
    assert(CompareAndStageEnrollment(recovered, emptyRevision, recoverable, conflict, occupied,
        stageRecovery, replayRecovery) == conflict);
    evidence[0] ^= 1;
    evidence[EnrollmentRecoveryDigestSize + 1] = 'X';
    assert(CompareAndStageEnrollment(recovered, emptyRevision, recoverable, conflict, occupied,
        stageRecovery, replayRecovery) == conflict);
    evidence[EnrollmentRecoveryDigestSize + 1] = ' ';
    assert(recoveryWrites == 1);

    // An odd-length authorization needs exactly one alignment byte in the LSA value.
    EnrollmentRecordView invalidRecovery = {};
    assert(!ReadEnrollmentRecord(snapshot, pendingSize - 1, &invalidRecovery));
    assert(!ReadEnrollmentRecord(snapshot, pendingSize + 1, &invalidRecovery));

    EnrollmentRecordView activatedRecovery = recovered;
    activatedRecovery.revision = nextRevision;
    activatedRecovery.activationRevision = activatedAt;
    activatedRecovery.pin = candidatePin;
    activatedRecovery.pinSize = sizeof(candidatePin);
    uint8_t afterActivation[160] = {};
    WriteEnrollmentRecord(afterActivation, activatedRecovery);
    const size_t recoveredActivatedSize = EnrollmentRecordSize(activatedRecovery.credentialSize,
        activatedRecovery.pinSize, true, activatedRecovery.evidenceSize);
    assert(ReadEnrollmentRecord(afterActivation, recoveredActivatedSize, &recovered));
    assert(recovered.evidenceSize == sizeof(evidence)
        && memcmp(recovered.evidence, evidence, sizeof(evidence)) == 0);
    assert(EnrollmentTransferStatus(recovered, stageId, false) == TransferStatus::PolicyDisabled);
    assert(EnrollmentTransferStatus(recovered, nextRevision, false) == TransferStatus::Missing);
    assert(EnrollmentTransferStatus(recovered, stageId, true) == TransferStatus::Active);
    assert(CompareAndStageEnrollment(recovered, emptyRevision, recoverable, conflict, occupied,
        stageRecovery, replayRecovery) == 0);
    assert(recoveryWrites == 1);

    // A local password repair changes the stored credential bytes and the PIN can be
    // cleared independently. Both mutations retain the exact evidence for this transfer.
    const uint8_t repairedCredential[] = { 0x19, 0x26, 0x54 };
    EnrollmentRecordView repaired = recovered;
    repaired.credential = repairedCredential;
    repaired.credentialSize = sizeof(repairedCredential);
    repaired.pin = nullptr;
    repaired.pinSize = 0;
    WriteEnrollmentRecord(snapshot, repaired);
    const size_t repairedSize = EnrollmentRecordSize(repaired.credentialSize, 0, true, repaired.evidenceSize);
    assert(ReadEnrollmentRecord(snapshot, repairedSize, &recovered));
    assert(recovered.evidenceSize == sizeof(evidence)
        && memcmp(recovered.evidence, evidence, sizeof(evidence)) == 0);
    assert(EnrollmentTransferStatus(recovered, stageId, true) == TransferStatus::Waiting);

    // A maximum-size recoverable transfer can activate with a sealed PIN reference.
    assert(!EnrollmentRecordSize(61214, SealedPinSize, true, EnrollmentRecoveryMaxBytes));
    assert(EnrollmentRecordSize(61214, sizeof(reference), true, EnrollmentRecoveryMaxBytes));
    activatedRecovery.evidence = evidence;
    activatedRecovery.pin = reference;
    activatedRecovery.pinSize = sizeof(reference);
    WriteEnrollmentRecord(afterActivation, activatedRecovery);
    const size_t referencedRecoverySize = EnrollmentRecordSize(activatedRecovery.credentialSize,
        activatedRecovery.pinSize, true, activatedRecovery.evidenceSize);
    assert(ReadEnrollmentRecord(afterActivation, referencedRecoverySize, &recovered));
    assert(ReadEnrollmentPinReference(recovered.pin, recovered.pinSize) == 1);
    assert(EnrollmentTransferStatus(recovered, stageId, true) == TransferStatus::Active);
    assert(recovered.evidenceSize == sizeof(evidence)
        && memcmp(recovered.evidence, evidence, sizeof(evidence)) == 0);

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
