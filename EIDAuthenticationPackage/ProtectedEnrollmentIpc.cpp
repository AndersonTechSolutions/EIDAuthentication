#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include "ProtectedEnrollmentFrame.h"
#include "../EIDCardLibrary/ProtectedEnrollment.h"

#pragma comment(lib, "Advapi32.lib")

namespace
{
    using namespace ProtectedEnrollment;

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
        if (GetFileType(pipe) != FILE_TYPE_PIPE
            || !GetHandleInformation(pipe, &handleFlags) || !(handleFlags & HANDLE_FLAG_INHERIT)
            || !GetNamedPipeInfo(pipe, &pipeFlags, nullptr, nullptr, &instances)
            || pipeFlags != PIPE_SERVER_END || instances != 1
            || !GetNamedPipeHandleStateW(pipe, &pipeMode, nullptr, nullptr, nullptr, nullptr, 0)
            || (pipeMode & (PIPE_NOWAIT | PIPE_READMODE_MESSAGE)) || !HasSystemOnlyAccess(pipe))
            return false;

        WCHAR clientName[256];
        // For a local connection, NPFS returns ERROR_PIPE_LOCAL instead of a computer name.
        // Any other failure is a refusal, as is every successful remote client name query.
        if (clientComputer(pipe, clientName, sizeof(clientName)) || GetLastError() != ERROR_PIPE_LOCAL)
            return false;
        return clientPid(pipe, &pid) && pid != 0;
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

    bool WriteResponse(HANDLE pipe, ResponseKind kind, DWORD status, const BYTE* revision = nullptr)
    {
        BYTE message[ResponseSize];
        EncodeResponse(message, kind, status, revision);
        DWORD written = 0;
        return WriteFile(pipe, message, sizeof(message), &written, nullptr) && written == sizeof(message);
    }

    void DecodeString(StringView source, PWSTR target)
    {
        for (size_t index = 0; index < source.units; ++index)
            target[index] = ReadU16(source.encoded + 2 * index);
        target[source.units] = 0;
    }

    DWORD RunRequest(const Request& request, BYTE revision[RevisionSize])
    {
        WCHAR account[MaxAccountUnits + 1];
        DecodeString(request.account, account);

        alignas(DWORD) BYTE sid[SidSize];
        std::memcpy(sid, request.sid, sizeof(sid));
        PWSTR expectedSid = nullptr;
        if (!ConvertSidToStringSidW(sid, &expectedSid))
            return GetLastError();

        BOOL success;
        WCHAR pin[MaxPinUnits + 1]{};
        if (request.operation == Operation::Inspect)
        {
            success = EIDReadEnrollmentRevision(account, expectedSid, revision);
        }
        else
        {
            DecodeString(request.pin, pin);
            success = EIDCommitProtectedEnrollment(account, expectedSid, request.revision,
                request.certSha256, request.credential, request.credentialSize, pin, revision);
        }
        const DWORD status = success ? ERROR_SUCCESS : GetLastError();
        SecureZeroMemory(pin, sizeof(pin));
        LocalFree(expectedSid);
        return !success && status == ERROR_SUCCESS ? ERROR_GEN_FAILURE : status;
    }

    DWORD ReadRequest(HANDLE pipe, BYTE revision[RevisionSize])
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
            status = RunRequest(request, revision);

        SecureZeroMemory(frame, size);
        HeapFree(GetProcessHeap(), 0, frame);
        return status;
    }
}

extern "C" VOID CALLBACK ProtectedEnrollmentV1(HWND, HINSTANCE, LPSTR command, int)
{
    if (!command || *command || !IsUnimpersonatedSystem())
        return;

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    GetStartupInfoW(&startup);
    if (!(startup.dwFlags & STARTF_USESTDHANDLES)
        || !HasProtectedPipePeers(startup.hStdInput, startup.hStdOutput)
        || !WriteResponse(startup.hStdOutput, ResponseKind::Ready, ERROR_SUCCESS))
        return;

    BYTE revision[RevisionSize]{};
    const DWORD status = ReadRequest(startup.hStdInput, revision);
    if (WriteResponse(startup.hStdOutput, ResponseKind::Result, status, revision))
        FlushFileBuffers(startup.hStdOutput);
}
