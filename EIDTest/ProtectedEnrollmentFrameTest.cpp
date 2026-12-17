#include "../EIDAuthenticationPackage/ProtectedEnrollmentFrame.h"

#include <cstring>
#include <cstdlib>
#include <iostream>
#include <vector>

using namespace ProtectedEnrollment;
using Bytes = std::vector<uint8_t>;

static void Expect(bool condition, const char* message)
{
    if (!condition)
    {
        std::cerr << message << '\n';
        std::exit(1);
    }
}

static Bytes InspectFrame()
{
    return {
        'E', 'I', 'D', 'P', 1, 0, 1, 0, 30, 0, 0, 0,
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        'A', 0,
        1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0,
        1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xE9, 3, 0, 0
    };
}

static Bytes CommitFrame()
{
    Bytes frame = InspectFrame();
    frame[6] = 2;
    frame[8] = 83;
    frame[14] = 1;
    frame[16] = 3;
    frame.insert(frame.end(), 16, 0x32);
    frame.insert(frame.end(), 32, 0x5A);
    frame.insert(frame.end(), {0xFE, 0, 0x7B, 'P', 0});
    return frame;
}

static bool Decode(const Bytes& frame)
{
    Request request{};
    return ParseRequest(frame.data(), frame.size(), request);
}

static void TestInspect()
{
    const Bytes inspect = InspectFrame();
    Request request{};
    Expect(ParseRequest(inspect.data(), inspect.size(), request), "valid inspect was rejected");
    Expect(request.operation == Operation::Inspect && request.account.units == 1
        && ReadU16(request.account.encoded) == 'A' && request.sid[8] == 21,
        "inspect arguments were decoded incorrectly");
    Expect(!request.revision && !request.certSha256 && !request.credential
        && request.credentialSize == 0 && request.pin.units == 0,
        "inspect has unexpected commit fields");
}

static void TestCommit()
{
    const Bytes commit = CommitFrame();
    Request request{};
    Expect(ParseRequest(commit.data(), commit.size(), request), "valid commit was rejected");
    Expect(request.operation == Operation::Commit && request.revision[15] == 0x32
        && request.certSha256[31] == 0x5A && request.credentialSize == 3
        && request.credential[0] == 0xFE && request.credential[1] == 0
        && request.credential[2] == 0x7B && request.pin.units == 1
        && ReadU16(request.pin.encoded) == 'P', "commit arguments were decoded incorrectly");
}

static void TestPinlessTransfer()
{
    const Bytes inspect = InspectFrame();
    Bytes stage = CommitFrame();
    stage[6] = 3;
    stage[8] += 6;
    stage[14] = 0;
    stage.resize(stage.size() - 2);
    stage.insert(stage.end(), {0x21, 0x43, 0x65, 0x87, 1, 0, 0, 0});
    Expect(!Decode(stage), "stage without its recovery evidence was accepted");
    const size_t evidenceOffset = stage.size();
    stage.insert(stage.end(), 32, 0x36);
    stage.insert(stage.end(), {'{', '}'});
    stage[8] += 34;
    Request request{};
    Expect(ParseRequest(stage.data(), stage.size(), request), "valid PIN-free stage was rejected");
    Expect(request.revision[15] == 0x32 && request.certSha256[31] == 0x5A
        && request.credentialSize == 3 && !request.pin.encoded && !request.pin.units
        && request.expiresAt == 0x187654321ULL && request.evidenceSize == 34
        && request.evidence[0] == 0x36 && request.evidence[32] == '{',
        "stage decoded unexpected secret fields");

    Bytes stagedWithPin = CommitFrame();
    stagedWithPin[6] = 3;
    Expect(!Decode(stagedWithPin), "stage accepted a PIN");
    Bytes expired = stage;
    std::fill(expired.begin() + evidenceOffset - 8, expired.begin() + evidenceOffset, 0);
    Expect(!Decode(expired), "stage accepted a zero deadline");
    stage.pop_back();
    Expect(!Decode(stage), "stage accepted partial recovery evidence");

    Bytes oversized = expired;
    oversized[evidenceOffset - 8] = 1;
    oversized.resize(evidenceOffset + 32 + 4097, 'x');
    const size_t bodySize = oversized.size() - HeaderSize;
    oversized[8] = static_cast<uint8_t>(bodySize);
    oversized[9] = static_cast<uint8_t>(bodySize >> 8);
    Expect(!Decode(oversized), "stage accepted an oversized recovery envelope");

    Bytes recover = inspect;
    recover[6] = 6;
    Expect(ParseRequest(recover.data(), recover.size(), request), "valid recovery query was rejected");
    Expect(request.operation == Operation::Recover && request.sid[8] == 21 && !request.revision &&
        !request.certSha256 && !request.credential && !request.pin.encoded && !request.evidence,
        "recovery request accepted more than the account SID");
    recover[8] += 1;
    recover.push_back(0);
    Expect(!Decode(recover), "recovery query accepted trailing data");

    Bytes activation = inspect;
    activation[6] = 4;
    activation[8] += 16 + 32;
    activation.insert(activation.end(), 16, 0x15);
    activation.insert(activation.end(), 32, 0x25);
    Expect(ParseRequest(activation.data(), activation.size(), request), "valid activation query was rejected");
    Expect(request.revision[15] == 0x15 && request.certSha256[31] == 0x25
        && !request.credential && !request.pin.encoded, "activation query decoded unexpected secret fields");
    activation.push_back(0);
    Expect(!Decode(activation), "activation query accepted trailing data");

    Bytes exportFrame = inspect;
    exportFrame[6] = 5;
    exportFrame[8] += 40;
    exportFrame.insert(exportFrame.end(), 32, 0x35);
    exportFrame.insert(exportFrame.end(), {0x21, 0x43, 0x65, 0x87, 1, 0, 0, 0});
    Expect(ParseRequest(exportFrame.data(), exportFrame.size(), request), "valid crypted-record export was rejected");
    Expect(!request.revision && request.certSha256[31] == 0x35
        && !request.credential && !request.pin.encoded && request.expiresAt == 0x187654321ULL,
        "export query decoded unexpected fields");
    exportFrame[14] = 1;
    Expect(!Decode(exportFrame), "export accepted a nonzero PIN length");
}

static void TestMalformedHeaders()
{
    const Bytes commit = CommitFrame();
    for (const size_t offset : {0, 4, 6, 8, 10, 13, 15, 18, 20})
    {
        Bytes changed = commit;
        changed[offset] ^= 0x80;
        Expect(!Decode(changed), "malformed header was accepted");
    }

    Bytes missingPin = commit;
    missingPin[14] = 0;
    missingPin[8] -= 2;
    missingPin.resize(missingPin.size() - 2);
    Expect(!Decode(missingPin), "commit without a PIN was accepted");

    Bytes missingCredential = commit;
    missingCredential[16] = 0;
    missingCredential[8] -= 3;
    missingCredential.erase(missingCredential.begin() + 102, missingCredential.begin() + 105);
    Expect(!Decode(missingCredential), "commit without a credential was accepted");

    Bytes missingAccount = InspectFrame();
    missingAccount[12] = 0;
    missingAccount[8] -= 2;
    missingAccount.erase(missingAccount.begin() + 24, missingAccount.begin() + 26);
    Expect(!Decode(missingAccount), "inspect without an account was accepted");

    Bytes inspectWithCommitFields = commit;
    inspectWithCommitFields[6] = 1;
    Expect(!Decode(inspectWithCommitFields), "inspect with commit fields was accepted");
}

static void TestExactLength()
{
    const Bytes commit = CommitFrame();
    for (size_t size = 0; size < commit.size(); ++size)
    {
        Request request{};
        Expect(!ParseRequest(commit.data(), size, request), "truncated frame was accepted");
    }
    Bytes trailing = commit;
    trailing.push_back(0);
    Expect(!Decode(trailing), "trailing byte was accepted");
    trailing = commit;
    trailing.insert(trailing.end(), commit.begin(), commit.end());
    Expect(!Decode(trailing), "duplicate frame was accepted");
}

static void TestSidAndUtf16()
{
    Bytes changed = InspectFrame();
    changed[27] = 4;
    Expect(!Decode(changed), "SID with a different sub-authority count was accepted");
    changed = InspectFrame();
    changed[34] = 22;
    Expect(!Decode(changed), "non-account SID was accepted");

    changed = InspectFrame();
    changed[24] = 0;
    Expect(!Decode(changed), "account with an embedded NUL was accepted");
    changed = InspectFrame();
    changed[25] = 0xDC;
    Expect(!Decode(changed), "account with an unpaired low surrogate was accepted");

    changed = CommitFrame();
    changed.back() = 0xD8;
    Expect(!Decode(changed), "PIN with an unpaired high surrogate was accepted");
    changed = CommitFrame();
    changed[105] = 0;
    Expect(!Decode(changed), "PIN with an embedded NUL was accepted");

    changed = InspectFrame();
    changed[8] = 32;
    changed[12] = 2;
    changed[24] = 0x3D;
    changed[25] = 0xD8;
    changed.insert(changed.begin() + 26, {0, 0xDE});
    Expect(Decode(changed), "valid UTF-16 surrogate pair was rejected");
}

static Bytes LargeCommit(uint16_t accountUnits, uint16_t pinUnits, uint32_t credentialSize)
{
    Bytes frame = CommitFrame();
    const uint32_t bodySize = 76 + 2 * accountUnits + 2 * pinUnits + credentialSize;
    for (size_t index = 0; index < 4; ++index)
    {
        frame[8 + index] = static_cast<uint8_t>(bodySize >> (8 * index));
        frame[16 + index] = static_cast<uint8_t>(credentialSize >> (8 * index));
    }
    frame[12] = static_cast<uint8_t>(accountUnits);
    frame[13] = static_cast<uint8_t>(accountUnits >> 8);
    frame[14] = static_cast<uint8_t>(pinUnits);
    frame[15] = static_cast<uint8_t>(pinUnits >> 8);
    frame.resize(102);
    frame.insert(frame.end(), credentialSize, 0x2A);
    for (uint16_t index = 0; index < pinUnits; ++index)
        frame.insert(frame.end(), {'P', 0});
    for (uint16_t index = 1; index < accountUnits; ++index)
        frame.insert(frame.begin() + 26, {'A', 0});
    return frame;
}

static void TestFieldLimits()
{
    Expect(Decode(LargeCommit(256, 64, 65374)), "maximum frame was rejected");
    Expect(!Decode(LargeCommit(257, 1, 1)), "oversized account was accepted");
    Expect(!Decode(LargeCommit(1, 65, 1)), "oversized PIN was accepted");
    Expect(!Decode(LargeCommit(1, 1, 65375)), "oversized credential was accepted");
}

static void TestResponse()
{
    uint8_t revision[16]{};
    revision[15] = 0x37;
    uint8_t response[28];
    const uint8_t expectedReady[28] = {'E', 'I', 'D', 'R', 1, 0, 0, 0};
    EncodeResponse(response, ResponseKind::Ready, 0, nullptr);
    Expect(std::memcmp(response, expectedReady, sizeof(response)) == 0,
        "ready message has incorrect bytes");

    uint8_t expectedResult[28] = {'E', 'I', 'D', 'R', 1, 0, 1, 0};
    expectedResult[27] = 0x37;
    EncodeResponse(response, ResponseKind::Result, 0, revision);
    Expect(std::memcmp(response, expectedResult, sizeof(response)) == 0,
        "success response does not contain the expected revision");

    const uint8_t expectedError[28] = {'E', 'I', 'D', 'R', 1, 0, 1, 0, 0x34, 0x12};
    EncodeResponse(response, ResponseKind::Result, 0x1234, revision);
    Expect(std::memcmp(response, expectedError, sizeof(response)) == 0,
        "error response does not contain the expected status and zero revision");
}

int main()
{
    TestInspect();
    TestCommit();
    TestPinlessTransfer();
    TestMalformedHeaders();
    TestExactLength();
    TestSidAndUtf16();
    TestFieldLimits();
    TestResponse();
    std::cout << "Protected enrollment frame tests passed\n";
}
