#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "../EIDCardLibrary/EnrollmentRecord.h"

namespace ProtectedEnrollment
{
    constexpr size_t HeaderSize = 24;
    constexpr size_t SidSize = 28;
    constexpr size_t RevisionSize = 16;
    constexpr size_t DigestSize = 32;
    constexpr size_t MaxAccountUnits = 256;
    constexpr size_t MaxPinUnits = 64;
    constexpr size_t MaxCredentialSize = 65374;
    constexpr size_t MaxFrameSize = HeaderSize + 2 * MaxAccountUnits + SidSize
        + RevisionSize + DigestSize + MaxCredentialSize + 2 * MaxPinUnits;
    constexpr size_t ResponseSize = 28;

    enum class Operation : uint16_t
    {
        Inspect = 1,
        Commit = 2,
        Stage = 3,
        Activation = 4,
        ExportCrypted = 5,
        Recover = 6
    };

    enum class ResponseKind : uint16_t
    {
        Ready = 0,
        Result = 1
    };

    struct Header
    {
        Operation operation;
        uint32_t bodySize;
        uint16_t accountUnits;
        uint16_t pinUnits;
        uint32_t credentialSize;
    };

    struct StringView
    {
        const uint8_t* encoded;
        uint16_t units;
    };

    struct Request
    {
        Operation operation;
        StringView account;
        const uint8_t* sid;
        const uint8_t* revision;
        const uint8_t* certSha256;
        const uint8_t* credential;
        uint32_t credentialSize;
        StringView pin;
        uint64_t expiresAt;
        const uint8_t* evidence;
        uint32_t evidenceSize;
    };

    inline uint16_t ReadU16(const uint8_t* bytes)
    {
        return static_cast<uint16_t>(bytes[0] | (bytes[1] << 8));
    }

    inline uint32_t ReadU32(const uint8_t* bytes)
    {
        return ReadU16(bytes) | (static_cast<uint32_t>(ReadU16(bytes + 2)) << 16);
    }

    inline bool ParseHeader(const uint8_t* bytes, size_t size, Header& header)
    {
        if (!bytes || size < HeaderSize || std::memcmp(bytes, "EIDP", 4) != 0
            || ReadU16(bytes + 4) != 1 || ReadU32(bytes + 20) != 0)
            return false;

        Header candidate{
            static_cast<Operation>(ReadU16(bytes + 6)),
            ReadU32(bytes + 8),
            ReadU16(bytes + 12),
            ReadU16(bytes + 14),
            ReadU32(bytes + 16)
        };
        if (!candidate.accountUnits || candidate.accountUnits > MaxAccountUnits
            || candidate.pinUnits > MaxPinUnits || candidate.credentialSize > MaxCredentialSize)
            return false;

        size_t expectedSize = 2 * candidate.accountUnits + SidSize;
        switch (candidate.operation)
        {
        case Operation::Inspect:
        case Operation::Recover:
            if (candidate.pinUnits || candidate.credentialSize)
                return false;
            break;
        case Operation::Commit:
            if (!candidate.credentialSize || !candidate.pinUnits)
                return false;
            expectedSize += RevisionSize + DigestSize + candidate.credentialSize + 2 * candidate.pinUnits;
            break;
        case Operation::Stage:
            if (candidate.pinUnits || !CanStageEnrollmentCredential(candidate.credentialSize))
                return false;
            expectedSize += RevisionSize + DigestSize + candidate.credentialSize + sizeof(uint64_t);
            if (candidate.bodySize <= expectedSize + EnrollmentRecoveryDigestSize
                || candidate.bodySize > expectedSize + EnrollmentRecoveryMaxBytes)
                return false;
            expectedSize = candidate.bodySize;
            break;
        case Operation::Activation:
        case Operation::ExportCrypted:
            if (candidate.pinUnits || candidate.credentialSize)
                return false;
            expectedSize += DigestSize;
            if (candidate.operation == Operation::Activation)
                expectedSize += RevisionSize;
            else
                expectedSize += sizeof(uint64_t);
            break;
        default:
            return false;
        }

        if (candidate.bodySize != expectedSize)
            return false;
        header = candidate;
        return true;
    }

    inline bool ValidUtf16(StringView text)
    {
        for (size_t index = 0; index < text.units; ++index)
        {
            const uint16_t unit = ReadU16(text.encoded + 2 * index);
            if (!unit || (unit >= 0xDC00 && unit <= 0xDFFF))
                return false;
            if (unit >= 0xD800 && unit <= 0xDBFF)
            {
                if (++index == text.units)
                    return false;
                const uint16_t low = ReadU16(text.encoded + 2 * index);
                if (low < 0xDC00 || low > 0xDFFF)
                    return false;
            }
        }
        return true;
    }

    inline bool ParseRequest(const uint8_t* bytes, size_t size, Request& request)
    {
        Header header{};
        if (!ParseHeader(bytes, size, header) || size != HeaderSize + header.bodySize)
            return false;

        Request candidate{};
        candidate.operation = header.operation;
        candidate.account = {bytes + HeaderSize, header.accountUnits};
        candidate.sid = candidate.account.encoded + 2 * header.accountUnits;

        // S-1-5-21, followed by three machine authority values and a RID.
        const uint8_t sidPrefix[] = {1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0};
        if (!ValidUtf16(candidate.account) || std::memcmp(candidate.sid, sidPrefix, sizeof(sidPrefix)))
            return false;

        const uint8_t* fields = candidate.sid + SidSize;
        if (candidate.operation == Operation::Commit || candidate.operation == Operation::Stage
            || candidate.operation == Operation::Activation)
        {
            candidate.revision = fields;
            fields += RevisionSize;
        }
        if (candidate.operation != Operation::Inspect && candidate.operation != Operation::Recover)
        {
            candidate.certSha256 = fields;
            fields += DigestSize;
        }
        if (header.credentialSize)
        {
            candidate.credential = fields;
            candidate.credentialSize = header.credentialSize;
        }
        if (header.pinUnits)
        {
            candidate.pin = {fields + header.credentialSize, header.pinUnits};
            if (!ValidUtf16(candidate.pin))
                return false;
        }

        if (candidate.operation == Operation::Stage || candidate.operation == Operation::ExportCrypted)
        {
            const uint8_t* deadline = fields + candidate.credentialSize;
            candidate.expiresAt = ReadU32(deadline) | (static_cast<uint64_t>(ReadU32(deadline + 4)) << 32);
            if (!candidate.expiresAt)
                return false;
            if (candidate.operation == Operation::Stage)
            {
                candidate.evidence = deadline + sizeof(uint64_t);
                candidate.evidenceSize = static_cast<uint32_t>(bytes + size - candidate.evidence);
            }
        }
        request = candidate;
        return true;
    }

    inline void EncodeResponse(uint8_t (&bytes)[ResponseSize], ResponseKind kind, uint32_t status,
        const uint8_t* revision)
    {
        std::memset(bytes, 0, sizeof(bytes));
        std::memcpy(bytes, "EIDR", 4);
        bytes[4] = 1;
        bytes[6] = static_cast<uint8_t>(kind);
        for (size_t index = 0; index < 4; ++index)
            bytes[8 + index] = static_cast<uint8_t>(status >> (8 * index));
        if (!status && kind == ResponseKind::Result && revision)
            std::memcpy(bytes + 12, revision, RevisionSize);
    }
}
