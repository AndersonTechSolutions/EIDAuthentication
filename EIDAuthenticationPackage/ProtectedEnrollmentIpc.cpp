#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <cstdio>

#include "ProtectedEnrollmentFrame.h"
#include "../EIDCardLibrary/EnrollmentRecord.h"
#include "../EIDCardLibrary/ProtectedEnrollment.h"

#pragma comment(lib, "Advapi32.lib")

namespace
{
    using namespace ProtectedEnrollment;

    static_assert(MaxPinUnits * 2 == EnrollmentPinTextMaxBytes, "the frame and storage PIN limits differ");
    static_assert(EnrollmentRecordHeaderSize + MaxCredentialSize + EnrollmentPinTextMaxBytes == EnrollmentRecordMaxBytes,
        "a committed credential must leave room for a legacy PIN");

    bool Refuse(const char* stage, DWORD status = GetLastError())
    {
        char message[128];
        const int length = std::snprintf(message, sizeof(message),
            "Protected enrollment IPC refused at %s (Windows %lu)\r\n", stage, status);
        const HANDLE error = GetStdHandle(STD_ERROR_HANDLE);
        DWORD written = 0;
        if (length > 0 && static_cast<size_t>(length) < sizeof(message) && error && error != INVALID_HANDLE_VALUE)
            WriteFile(error, message, length, &written, nullptr);
        return false;
    }

    bool IsSystemProcess(HANDLE process)
    {
        HANDLE token = nullptr;
        if (!OpenProcessToken(process, TOKEN_QUERY, &token))
            return false;

        alignas(TOKEN_USER) BYTE tokenInfo[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
        DWORD size = 0;
        const bool isSystem = GetTokenInformation(token, TokenUser, tokenInfo, sizeof(tokenInfo), &size)
            && IsWellKnownSid(reinterpret_cast<TOKEN_USER*>(tokenInfo)->User.Sid, WinLocalSystemSid);
        CloseHandle(token);
        return isSystem;
    }

    bool IsUnimpersonatedSystem()
    {
        HANDLE token = nullptr;
        if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token))
        {
            CloseHandle(token);
            return false;
        }
        return GetLastError() == ERROR_NO_TOKEN && IsSystemProcess(GetCurrentProcess());
    }

    bool HasSystemOnlyAccess(HANDLE pipe)
    {
        PSID owner = nullptr;
        PACL dacl = nullptr;
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        if (GetSecurityInfo(pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &owner, nullptr, &dacl, nullptr, &descriptor) != ERROR_SUCCESS)
            return false;

        bool allowed = false;
        if (owner && IsWellKnownSid(owner, WinLocalSystemSid) && dacl && dacl->AceCount == 1)
        {
            void* entry = nullptr;
            if (GetAce(dacl, 0, &entry))
            {
                auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(entry);
                const size_t minimumSize = offsetof(ACCESS_ALLOWED_ACE, SidStart) + GetSidLengthRequired(1);
                allowed = ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && ace->Header.AceFlags == 0
                    && ace->Header.AceSize == minimumSize
                    && (ace->Mask == FILE_ALL_ACCESS || ace->Mask == GENERIC_ALL)
                    && IsWellKnownSid(&ace->SidStart, WinLocalSystemSid);
            }
        }
        LocalFree(descriptor);
        return allowed;
    }

    using ClientPidFn = BOOL (WINAPI*)(HANDLE, PULONG);
    using ClientComputerFn = BOOL (WINAPI*)(HANDLE, LPWSTR, ULONG);

    template<typename Function>
    Function ResolvePipeFunction(const char* name)
    {
        // Permit the DLL to load on systems that lack the peer identity APIs.
        // The protected export refuses access on those systems.
        const FARPROC address = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), name);
        Function result = nullptr;
        static_assert(sizeof(result) == sizeof(address), "Windows function pointer widths must match");
        std::memcpy(&result, &address, sizeof(result));
        return result;
    }

    bool GetLocalPipePeer(HANDLE pipe, ClientPidFn clientPid, ClientComputerFn clientComputer, ULONG& pid)
    {
        DWORD handleFlags = 0;
        DWORD pipeFlags = 0;
        DWORD pipeMode = 0;
        DWORD instances = 0;
        if (GetFileType(pipe) != FILE_TYPE_PIPE)
            return Refuse("pipe type");
        if (!GetHandleInformation(pipe, &handleFlags))
            return Refuse("handle flags");
        if (!(handleFlags & HANDLE_FLAG_INHERIT))
            return Refuse("handle inheritance", handleFlags);
        if (!GetNamedPipeInfo(pipe, &pipeFlags, nullptr, nullptr, &instances))
            return Refuse("pipe information");
        constexpr DWORD required = PIPE_SERVER_END | PIPE_REJECT_REMOTE_CLIENTS;
        constexpr DWORD checked = required | PIPE_TYPE_MESSAGE;
        if ((pipeFlags & checked) != required || instances != 1)
            return Refuse("server pipe configuration", pipeFlags);
        if (!GetNamedPipeHandleStateW(pipe, &pipeMode, nullptr, nullptr, nullptr, nullptr, 0))
            return Refuse("pipe state");
        if (pipeMode & (PIPE_NOWAIT | PIPE_READMODE_MESSAGE))
            return Refuse("pipe mode", pipeMode);
        if (!HasSystemOnlyAccess(pipe))
            return Refuse("pipe ACL");

        WCHAR clientName[256];
        if (clientComputer(pipe, clientName, sizeof(clientName)))
            return Refuse("client computer resolved", ERROR_SUCCESS);
        if (GetLastError() != ERROR_PIPE_LOCAL)
            return Refuse("client computer");
        if (!clientPid(pipe, &pid) || !pid)
            return Refuse("client process");
        return true;
    }

    bool HasProtectedPipePeers(HANDLE requestPipe, HANDLE replyPipe)
    {
        if (!requestPipe || !replyPipe || requestPipe == replyPipe)
            return false;

        const ClientPidFn clientPid = ResolvePipeFunction<ClientPidFn>("GetNamedPipeClientProcessId");
        const ClientComputerFn clientComputer =
            ResolvePipeFunction<ClientComputerFn>("GetNamedPipeClientComputerNameW");
        ULONG requestPid = 0;
        ULONG replyPid = 0;
        if (!clientPid || !clientComputer
            || !GetLocalPipePeer(requestPipe, clientPid, clientComputer, requestPid)
            || !GetLocalPipePeer(replyPipe, clientPid, clientComputer, replyPid)
            || requestPid != replyPid || requestPid == GetCurrentProcessId())
            return false;

        HANDLE peer = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, requestPid);
        if (!peer)
            return false;
        const bool isSystem = IsSystemProcess(peer);
        CloseHandle(peer);
        return isSystem
            && SetHandleInformation(requestPipe, HANDLE_FLAG_INHERIT, 0)
            && SetHandleInformation(replyPipe, HANDLE_FLAG_INHERIT, 0);
    }

    bool ReadExact(HANDLE pipe, BYTE* bytes, DWORD size)
    {
        while (size)
        {
            DWORD read = 0;
            if (!ReadFile(pipe, bytes, size, &read, nullptr) || !read)
                return false;
            size -= read;
            bytes += read;
        }
        return true;
    }

    bool EndOfRequest(HANDLE pipe)
    {
        BYTE trailing = 0;
        DWORD read = 0;
        const BOOL result = ReadFile(pipe, &trailing, 1, &read, nullptr);
        const DWORD status = result ? ERROR_SUCCESS : GetLastError();
        SecureZeroMemory(&trailing, sizeof(trailing));
        return !result && status == ERROR_BROKEN_PIPE;
    }

    bool WriteExact(HANDLE pipe, const BYTE* data, DWORD size)
    {
        DWORD written = 0;
        return WriteFile(pipe, data, size, &written, nullptr) && written == size;
    }

    bool WriteResponse(HANDLE pipe, ResponseKind kind, DWORD status, const BYTE* revision = nullptr)
    {
        BYTE message[ResponseSize];
        EncodeResponse(message, kind, status, revision);
        return WriteExact(pipe, message, sizeof(message));
    }

    struct ResponsePayload
    {
        BYTE* bytes = nullptr;
        DWORD size = 0;

        ~ResponsePayload()
        {
            if (bytes)
            {
                SecureZeroMemory(bytes, size);
                HeapFree(GetProcessHeap(), 0, bytes);
            }
        }
    };

    void DecodeString(StringView source, PWSTR target)
    {
        for (size_t index = 0; index < source.units; ++index)
            target[index] = ReadU16(source.encoded + 2 * index);
        target[source.units] = 0;
    }

    DWORD RunRequest(const Request& request, BYTE revision[RevisionSize], ResponsePayload& payload)
    {
        WCHAR account[MaxAccountUnits + 1];
        DecodeString(request.account, account);

        alignas(DWORD) BYTE sid[SidSize];
        std::memcpy(sid, request.sid, sizeof(sid));
        PWSTR expectedSid = nullptr;
        if (!ConvertSidToStringSidW(sid, &expectedSid))
            return GetLastError();

        BOOL success = FALSE;
        WCHAR pin[MaxPinUnits + 1]{};
        switch (request.operation)
        {
        case Operation::Inspect:
            success = EIDReadEnrollmentRevision(account, expectedSid, revision);
            break;
        case Operation::Commit:
            DecodeString(request.pin, pin);
            success = EIDCommitProtectedEnrollment(account, expectedSid, request.revision,
                request.certSha256, request.credential, request.credentialSize, pin, revision);
            break;
        case Operation::Stage:
            success = EIDStageProtectedEnrollment(account, expectedSid, request.revision,
                request.certSha256, request.credential, request.credentialSize, request.expiresAt,
                request.evidence, request.evidenceSize, revision);
            break;
        case Operation::Activation:
            success = EIDReadEnrollmentActivation(account, expectedSid, request.revision, request.certSha256, revision);
            break;
        case Operation::ExportCrypted:
            success = EIDExportCryptedEnrollment(account, expectedSid, request.certSha256,
                request.expiresAt, MaxCredentialSize, &payload.bytes, &payload.size);
            break;
        case Operation::Recover:
            success = EIDReadEnrollmentRecovery(account, expectedSid, revision, &payload.bytes, &payload.size);
            break;
        }
        const DWORD status = success ? ERROR_SUCCESS : GetLastError();
        SecureZeroMemory(pin, sizeof(pin));
        LocalFree(expectedSid);
        return !success && status == ERROR_SUCCESS ? ERROR_GEN_FAILURE : status;
    }

    DWORD ReadRequest(HANDLE pipe, BYTE revision[RevisionSize], ResponsePayload& payload)
    {
        BYTE bytes[HeaderSize];
        Header header{};
        if (!ReadExact(pipe, bytes, sizeof(bytes)) || !ParseHeader(bytes, sizeof(bytes), header))
        {
            SecureZeroMemory(bytes, sizeof(bytes));
            return ERROR_INVALID_DATA;
        }

        const size_t size = HeaderSize + header.bodySize;
        BYTE* frame = static_cast<BYTE*>(HeapAlloc(GetProcessHeap(), 0, size));
        if (frame)
            std::memcpy(frame, bytes, sizeof(bytes));
        SecureZeroMemory(bytes, sizeof(bytes));
        if (!frame)
            return ERROR_OUTOFMEMORY;

        Request request{};
        DWORD status = ERROR_INVALID_DATA;
        if (ReadExact(pipe, frame + HeaderSize, header.bodySize) && ParseRequest(frame, size, request)
            && EndOfRequest(pipe))
            status = RunRequest(request, revision, payload);

        SecureZeroMemory(frame, size);
        HeapFree(GetProcessHeap(), 0, frame);
        return status;
    }
}

extern "C" VOID CALLBACK ProtectedEnrollmentV1(HWND, HINSTANCE, LPSTR command, int)
{
    if (!IsUnimpersonatedSystem())
        return;
    if (!command || *command)
    {
        Refuse("rundll32 arguments", ERROR_INVALID_PARAMETER);
        return;
    }

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    GetStartupInfoW(&startup);
    if (!(startup.dwFlags & STARTF_USESTDHANDLES))
    {
        Refuse("startup standard handles", ERROR_INVALID_HANDLE);
        return;
    }
    if (!HasProtectedPipePeers(startup.hStdInput, startup.hStdOutput))
    {
        Refuse("peer validation");
        return;
    }
    if (!WriteResponse(startup.hStdOutput, ResponseKind::Ready, ERROR_SUCCESS))
    {
        Refuse("ready write");
        return;
    }

    BYTE revision[RevisionSize]{};
    ResponsePayload payload;
    const DWORD status = ReadRequest(startup.hStdInput, revision, payload);
    if (!WriteResponse(startup.hStdOutput, ResponseKind::Result, status, revision))
        return;
    if (status == ERROR_SUCCESS && payload.bytes)
    {
        BYTE size[4];
        for (size_t index = 0; index < sizeof(size); ++index)
            size[index] = static_cast<BYTE>(payload.size >> (index * 8));
        if (!WriteExact(startup.hStdOutput, size, sizeof(size))
            || !WriteExact(startup.hStdOutput, payload.bytes, payload.size))
            return;
    }
    FlushFileBuffers(startup.hStdOutput);
}
