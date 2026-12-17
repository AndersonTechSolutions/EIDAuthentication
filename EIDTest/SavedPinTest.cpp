// Run with c++ -std=c++11 -Wall -Wextra -Werror -pedantic EIDTest/SavedPinTest.cpp.
#include "../EIDCardLibrary/SavedPin.h"

#include <cassert>
#include <cstring>

namespace
{
    const uint8_t pin1234[] = { '1', 0, '2', 0, '3', 0, '4', 0 };
    const uint32_t NteBadKeyset = 0x80090016;
    const uint32_t NteBadData = 0x80090005;

    // Stands in for the platform key: a reversible scramble with a checksum.
    struct FakeTpm
    {
        bool present = true;
        bool keyExists = false;
        bool flipRoundTrip = false;
        uint32_t probeError = 0;
        uint32_t sealError = 0;
        uint32_t unsealError = 0;
        unsigned seals = 0;

        static uint8_t Checksum(const uint8_t* bytes)
        {
            uint8_t sum = 0x33;
            for (size_t i = 0; i + 1 < SealedPinCiphertextSize; ++i)
                sum = static_cast<uint8_t>(sum * 31 + bytes[i]);
            return sum;
        }

        uint32_t Probe(bool* usable)
        {
            *usable = present;
            return probeError;
        }

        uint32_t Seal(const uint8_t* plain, size_t size, uint8_t* ciphertext)
        {
            ++seals;
            if (sealError)
                return sealError;
            keyExists = true;
            std::memset(ciphertext, 0xa5, SealedPinCiphertextSize);
            ciphertext[0] = static_cast<uint8_t>(size);
            for (size_t i = 0; i < size; ++i)
                ciphertext[1 + i] = static_cast<uint8_t>(plain[i] ^ 0x5a);
            ciphertext[SealedPinCiphertextSize - 1] = Checksum(ciphertext);
            return 0;
        }

        uint32_t Unseal(const uint8_t* ciphertext, uint8_t* plain, size_t* size)
        {
            if (unsealError)
                return unsealError;
            if (!keyExists)
                return NteBadKeyset;
            if (ciphertext[SealedPinCiphertextSize - 1] != Checksum(ciphertext) || ciphertext[0] > 190)
                return NteBadData;
            *size = ciphertext[0];
            for (size_t i = 0; i < *size; ++i)
                plain[i] = static_cast<uint8_t>(ciphertext[1 + i] ^ 0x5a ^ (flipRoundTrip ? 1 : 0));
            return 0;
        }
    };

    bool Contains(const uint8_t* bytes, size_t size, const uint8_t* part, size_t partSize)
    {
        for (size_t i = 0; i + partSize <= size; ++i)
        {
            if (std::memcmp(bytes + i, part, partSize) == 0)
                return true;
        }
        return false;
    }

    void SealedPinsRoundTripOnlyForTheirOwnSlot()
    {
        FakeTpm tpm;
        SavedPinField field = {};
        assert(ProtectSavedPin(tpm, 0x3e9, pin1234, sizeof(pin1234), SavedPinForm::None, &field) == 0);
        assert(field.sealed && field.size == SealedPinSize);
        assert(ClassifySavedPin(field.bytes, field.size) == SavedPinForm::Sealed);
        assert(!Contains(field.bytes, field.size, pin1234, sizeof(pin1234)));

        uint8_t pin[EnrollmentPinTextMaxBytes];
        size_t size = 0;
        assert(RevealSavedPin(tpm, 0x3e9, field.bytes, field.size, pin, &size) == 0);
        assert(size == sizeof(pin1234) && std::memcmp(pin, pin1234, size) == 0);

        // The account RID is sealed with the PIN: another account or the station slot can't use it.
        assert(RevealSavedPin(tpm, 0x3ea, field.bytes, field.size, pin, &size) == SavedPinUnreadable && !size);
        assert(RevealSavedPin(tpm, 0, field.bytes, field.size, pin, &size) == SavedPinUnreadable && !size);

        // Legacy PINs stay readable until they are migrated.
        assert(RevealSavedPin(tpm, 0x3e9, pin1234, sizeof(pin1234), pin, &size) == 0);
        assert(size == sizeof(pin1234) && std::memcmp(pin, pin1234, size) == 0);
        assert(RevealSavedPin(tpm, 0x3e9, nullptr, 0, pin, &size) == SavedPinNotFound && !size);
        const uint8_t odd[] = { '1', 0, '2' };
        assert(RevealSavedPin(tpm, 0x3e9, odd, sizeof(odd), pin, &size) == SavedPinInvalid && !size);
    }

    void OnlyAMissingTpmKeepsThePinInLegacyForm()
    {
        FakeTpm absent;
        absent.present = false;
        SavedPinField field = {};
        assert(ProtectSavedPin(absent, 7, pin1234, sizeof(pin1234), SavedPinForm::None, &field) == 0);
        assert(!field.sealed && field.size == sizeof(pin1234) && std::memcmp(field.bytes, pin1234, field.size) == 0);
        assert(ProtectSavedPin(absent, 7, pin1234, sizeof(pin1234), SavedPinForm::Legacy, &field) == 0);
        assert(!field.sealed && field.size == sizeof(pin1234) && absent.seals == 0);

        // A sealed PIN is never replaced by a legacy one.
        assert(ProtectSavedPin(absent, 7, pin1234, sizeof(pin1234), SavedPinForm::Sealed, &field) == SavedPinTpmMissing);
        assert(!field.size && !field.sealed);
        assert(ProtectSavedPin(absent, 7, pin1234, sizeof(pin1234), SavedPinForm::Invalid, &field) == SavedPinTpmMissing);
        assert(!field.size);

        // A TPM that is present but fails is an error, not a reason to store the PIN unsealed.
        const uint32_t tbsServiceNotRunning = 0x80284008, ntePerm = 0x80090010;
        FakeTpm notRunning;
        notRunning.probeError = tbsServiceNotRunning;
        assert(ProtectSavedPin(notRunning, 7, pin1234, sizeof(pin1234), SavedPinForm::None, &field) == tbsServiceNotRunning);
        assert(!field.size && notRunning.seals == 0);
        FakeTpm denied;
        denied.sealError = ntePerm;
        assert(ProtectSavedPin(denied, 7, pin1234, sizeof(pin1234), SavedPinForm::Legacy, &field) == ntePerm);
        assert(!field.size);
        FakeTpm mismatched;
        mismatched.flipRoundTrip = true;
        assert(ProtectSavedPin(mismatched, 7, pin1234, sizeof(pin1234), SavedPinForm::None, &field) == SavedPinUnreadable);
        assert(!field.size && !field.sealed);
        const uint8_t empty[2] = {};
        assert(ProtectSavedPin(absent, 7, empty, sizeof(empty), SavedPinForm::None, &field) == SavedPinInvalid);
        assert(ProtectSavedPin(absent, 7, pin1234, 0, SavedPinForm::None, &field) == SavedPinInvalid);
    }

    // Any failure to open a sealed PIN must read as "type the PIN", never as "no PIN saved",
    // which would let a caller fall back to the legacy or station PIN.
    void CorruptedCiphertextRequiresTypingThePin()
    {
        FakeTpm tpm;
        SavedPinField field = {};
        assert(ProtectSavedPin(tpm, 7, pin1234, sizeof(pin1234), SavedPinForm::None, &field) == 0);
        uint8_t pin[EnrollmentPinTextMaxBytes];
        size_t size = 0;

        field.bytes[SealedPinHeaderSize + 9] ^= 0x40;
        assert(RevealSavedPin(tpm, 7, field.bytes, field.size, pin, &size) == NteBadData && !size);
        field.bytes[SealedPinHeaderSize + 9] ^= 0x40;

        // Reading never creates the key: a deleted key leaves the PIN unreadable.
        FakeTpm keyless;
        assert(RevealSavedPin(keyless, 7, field.bytes, field.size, pin, &size) == NteBadKeyset && !size);
        assert(!keyless.keyExists);

        FakeTpm confusing;
        confusing.unsealError = SavedPinNotFound;
        assert(RevealSavedPin(confusing, 7, field.bytes, field.size, pin, &size) == SavedPinUnreadable && !size);

        // A well-formed ciphertext whose content is not a PIN for this slot is refused too.
        uint8_t scrambled[SealedPinSize] = { 0, 0, 1, 0 };
        const uint8_t noPin[] = { 7, 0, 0, 0 };
        assert(tpm.Seal(noPin, sizeof(noPin), scrambled + SealedPinHeaderSize) == 0);
        assert(RevealSavedPin(tpm, 7, scrambled, sizeof(scrambled), pin, &size) == SavedPinUnreadable && !size);
        const uint8_t nulPin[] = { 7, 0, 0, 0, '1', 0, 0, 0 };
        assert(tpm.Seal(nulPin, sizeof(nulPin), scrambled + SealedPinHeaderSize) == 0);
        assert(RevealSavedPin(tpm, 7, scrambled, sizeof(scrambled), pin, &size) == SavedPinUnreadable && !size);
        assert(RevealSavedPin(tpm, 7, field.bytes, field.size, pin, &size) == 0 && size == sizeof(pin1234));
    }

    void LegacyPinsAreSealedInPlaceWhenTheTpmIsUsable()
    {
        FakeTpm tpm;
        SavedPinField field = {};
        assert(SealLegacyPin(tpm, 7, pin1234, sizeof(pin1234), &field) == 0);
        assert(field.sealed && field.size == SealedPinSize);
        uint8_t pin[EnrollmentPinTextMaxBytes];
        size_t size = 0;
        assert(RevealSavedPin(tpm, 7, field.bytes, field.size, pin, &size) == 0);
        assert(size == sizeof(pin1234) && std::memcmp(pin, pin1234, size) == 0);

        // Nothing to write for an absent or already sealed PIN, or without a usable TPM.
        SavedPinField again = {};
        assert(SealLegacyPin(tpm, 7, field.bytes, field.size, &again) == 0 && !again.sealed && !again.size);
        assert(SealLegacyPin(tpm, 7, nullptr, 0, &again) == 0 && !again.sealed && !again.size);
        FakeTpm absent;
        absent.present = false;
        assert(SealLegacyPin(absent, 7, pin1234, sizeof(pin1234), &again) == 0 && !again.sealed && !again.size);
        assert(tpm.seals == 1 && absent.seals == 0);

        // A failing TPM or a corrupt field is reported and nothing is written.
        FakeTpm denied;
        denied.sealError = 0x80090010;
        assert(SealLegacyPin(denied, 7, pin1234, sizeof(pin1234), &again) == 0x80090010 && !again.size);
        const uint8_t odd[] = { '1', 0, '2' };
        assert(SealLegacyPin(tpm, 7, odd, sizeof(odd), &again) == SavedPinInvalid && !again.size);
    }

    void SealedHeaderIsDisjointFromLegacyPins()
    {
        assert(ClassifySavedPin(nullptr, 0) == SavedPinForm::None);
        assert(ClassifySavedPin(pin1234, sizeof(pin1234)) == SavedPinForm::Legacy);

        // A sealed PIN starts with a NUL code unit, which no legacy PIN contains.
        uint8_t sealed[SealedPinSize] = { 0, 0, 1, 0 };
        sealed[SealedPinHeaderSize] = 0x7f;
        assert(ClassifySavedPin(sealed, sizeof(sealed)) == SavedPinForm::Sealed);
        assert(!IsEnrollmentPin(sealed, EnrollmentPinTextMaxBytes));

        // Strict parsing: wrong length, unknown format, or a non-NUL tag is neither form.
        assert(ClassifySavedPin(sealed, sizeof(sealed) - 1) == SavedPinForm::Invalid);
        sealed[2] = 2;
        assert(ClassifySavedPin(sealed, sizeof(sealed)) == SavedPinForm::Invalid);
        sealed[2] = 1;
        sealed[1] = 1;
        assert(ClassifySavedPin(sealed, sizeof(sealed)) == SavedPinForm::Invalid);
        const uint8_t odd[] = { '1', 0, '2' };
        assert(ClassifySavedPin(odd, sizeof(odd)) == SavedPinForm::Invalid);
        uint8_t tooLong[EnrollmentPinTextMaxBytes + 2];
        for (size_t i = 0; i < sizeof(tooLong); i += 2)
        {
            tooLong[i] = '7';
            tooLong[i + 1] = 0;
        }
        assert(ClassifySavedPin(tooLong, sizeof(tooLong) - 2) == SavedPinForm::Legacy);
        assert(ClassifySavedPin(tooLong, sizeof(tooLong)) == SavedPinForm::Invalid);
    }
}

int main()
{
    SealedHeaderIsDisjointFromLegacyPins();
    SealedPinsRoundTripOnlyForTheirOwnSlot();
    OnlyAMissingTpmKeepsThePinInLegacyForm();
    CorruptedCiphertextRequiresTypingThePin();
    LegacyPinsAreSealedInPlaceWhenTheTpmIsUsable();
}
