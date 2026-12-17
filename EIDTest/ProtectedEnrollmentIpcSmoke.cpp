#include <windows.h>
#include <lmerr.h>
#include <ntsecapi.h>
#include <io.h>
#include <sddl.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <cwchar>
#include <string>
#include <vector>

#include "../EIDCardLibrary/EnrollmentStorage.h"
#include "../EIDCardLibrary/LsaSecretWrite.h"
#include "../EIDCardLibrary/SavedPin.h"
#include "../EIDCardLibrary/SavedPinKey.h"

#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Ncrypt.lib")

namespace
{
    constexpr DWORD TimeoutMs = 12000;
    std::FILE* logFile = nullptr;

    void Require(bool condition, const char* message)
    {
        if (condition)
            return;
        if (logFile)
            std::fprintf(logFile, "%s (last error %lu)\n", message, GetLastError());
        std::exit(1);
    }

    void CheckLsaReplacement()
    {
        WCHAR nameBuffer[64];
        swprintf_s(nameBuffer, L"L$_EID_Smoke_%08X", GetCurrentProcessId());
        const auto nameSize = static_cast<USHORT>(wcslen(nameBuffer) * sizeof(WCHAR));
        LSA_UNICODE_STRING name{ nameSize, nameSize, nameBuffer };
        LSA_OBJECT_ATTRIBUTES attributes = {};
        LSA_HANDLE policy = nullptr;
        Require(LsaOpenPolicy(nullptr, &attributes, POLICY_CREATE_SECRET, &policy) == 0,
            "Could not open LSA policy for synthetic secret");

        WCHAR original = L'x', replacement = L'y';
        LSA_UNICODE_STRING value{ sizeof(WCHAR), sizeof(WCHAR), &original };
        const NTSTATUS first = LsaStorePrivateData(policy, &name, &value);
        value.Buffer = &replacement;
        const NTSTATUS second = ReplaceLsaSecretAndHistory(policy, &name, &value);

        using QuerySecret = NTSTATUS (NTAPI*)(LSA_HANDLE, PLSA_UNICODE_STRING*, LARGE_INTEGER*,
            PLSA_UNICODE_STRING*, LARGE_INTEGER*);
        const auto open = LsaSecretExport<OpenLsaSecret>("LsaOpenSecret");
        const auto query = LsaSecretExport<QuerySecret>("LsaQuerySecret");
        LSA_HANDLE secret = nullptr;
        constexpr ACCESS_MASK QueryValue = 2;
        bool replacedBoth = false;
        if (open && query && !open(policy, &name, QueryValue, &secret))
        {
            PLSA_UNICODE_STRING current = nullptr, previous = nullptr;
            if (!query(secret, &current, nullptr, &previous, nullptr))
            {
                replacedBoth = current && previous && current->Length == sizeof(WCHAR) &&
                    previous->Length == sizeof(WCHAR) && current->Buffer[0] == replacement &&
                    previous->Buffer[0] == replacement;
            }
            if (current)
                LsaFreeMemory(current);
            if (previous)
                LsaFreeMemory(previous);
            LsaClose(secret);
        }
        const NTSTATUS removed = LsaStorePrivateData(policy, &name, nullptr);
        LsaClose(policy);

        std::fprintf(logFile, "LSA synthetic secret create, replace, remove: %08lX %08lX %08lX\n",
            static_cast<unsigned long>(first), static_cast<unsigned long>(second), static_cast<unsigned long>(removed));
        Require(first == 0 && second == 0 && removed == 0, "Could not replace and remove synthetic secret");
        Require(replacedBoth, "LSA replacement did not update both current and previous values");
        std::fprintf(logFile, "LSA replacement updated both synthetic values\n");
    }

    std::vector<BYTE> InspectFrame()
    {
        const char name[] = "EidIpcSmokeQ7Z9";
        const BYTE units = sizeof(name) - 1;
        const BYTE sid[] = {
            1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0,
            1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xE9, 3, 0, 0
        };
        std::vector<BYTE> frame{
            'E', 'I', 'D', 'P', 1, 0, 1, 0, static_cast<BYTE>(sizeof(sid) + 2 * units), 0, 0, 0,
            units, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        };
        for (size_t index = 0; index < units; ++index)
        {
            frame.push_back(static_cast<BYTE>(name[index]));
            frame.push_back(0);
        }
        frame.insert(frame.end(), sid, sid + sizeof(sid));
        return frame;
    }

    void AppendExpiry(std::vector<BYTE>& frame)
    {
        const auto expires = static_cast<std::uint64_t>(std::time(nullptr)) + 60;
        frame[8] += sizeof(expires);
        for (unsigned offset = 0; offset < sizeof(expires); ++offset)
            frame.push_back(static_cast<BYTE>(expires >> (offset * 8)));
    }

    struct Pipe
    {
        HANDLE server;
        HANDLE client;
    };

    Pipe CreatePipePair(const std::wstring& name, SECURITY_ATTRIBUTES& security, DWORD clientAccess, bool rejectRemote)
    {
        const HANDLE server = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | (rejectRemote ? PIPE_REJECT_REMOTE_CLIENTS : 0),
            1, 4096, 4096, 0, &security);
        Require(server != INVALID_HANDLE_VALUE, "CreateNamedPipe failed");
        const HANDLE client = CreateFileW(name.c_str(), clientAccess, 0, nullptr, OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        Require(client != INVALID_HANDLE_VALUE, "CreateFile on pipe failed");
        Require(ConnectNamedPipe(server, nullptr) || GetLastError() == ERROR_PIPE_CONNECTED,
            "ConnectNamedPipe failed");
        return {server, client};
    }

    HANDLE Launch(LPCWSTR dll, HANDLE request, HANDLE response)
    {
        const HANDLE source = reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(logFile)));
        HANDLE error = nullptr;
        Require(DuplicateHandle(GetCurrentProcess(), source, GetCurrentProcess(), &error, 0, TRUE,
            DUPLICATE_SAME_ACCESS), "Unable to inherit the smoke log as child stderr");
        HANDLE handles[] = {request, response, error};

        SIZE_T attributesSize = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &attributesSize);
        auto* attributes = static_cast<PPROC_THREAD_ATTRIBUTE_LIST>(
            HeapAlloc(GetProcessHeap(), 0, attributesSize));
        Require(attributes && InitializeProcThreadAttributeList(attributes, 1, 0, &attributesSize),
            "InitializeProcThreadAttributeList failed");
        Require(UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handles, sizeof(handles), nullptr, nullptr), "UpdateProcThreadAttribute failed");

        STARTUPINFOEXW startup{};
        startup.StartupInfo.cb = sizeof(startup);
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = request;
        startup.StartupInfo.hStdOutput = response;
        startup.StartupInfo.hStdError = error;
        startup.lpAttributeList = attributes;

        WCHAR systemDirectory[MAX_PATH];
        const UINT count = GetSystemDirectoryW(systemDirectory, ARRAYSIZE(systemDirectory));
        Require(count && count < ARRAYSIZE(systemDirectory), "GetSystemDirectory failed");
        const std::wstring rundll32 = std::wstring(systemDirectory) + L"\\rundll32.exe";
        std::wstring command = L"\"" + rundll32 + L"\" \"" + dll + L"\",ProtectedEnrollmentV1";
        PROCESS_INFORMATION process{};
        const BOOL created = CreateProcessW(rundll32.c_str(), &command[0], nullptr, nullptr, TRUE,
            EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr, &startup.StartupInfo, &process);
        const DWORD createError = GetLastError();
        DeleteProcThreadAttributeList(attributes);
        HeapFree(GetProcessHeap(), 0, attributes);
        CloseHandle(error);
        SetLastError(createError);
        Require(created, "CreateProcess for the protected export failed");
        CloseHandle(process.hThread);
        return process.hProcess;
    }

    void CheckReply(HANDLE pipe, BYTE kind, DWORD status)
    {
        std::fprintf(logFile, "Waiting for response type %u\n", static_cast<unsigned>(kind));
        std::fflush(logFile);
        BYTE reply[28]{};
        DWORD pending = 0;
        const ULONGLONG end = GetTickCount64() + TimeoutMs;
        do
        {
            Require(PeekNamedPipe(pipe, nullptr, 0, nullptr, &pending, nullptr),
                "pipe closed before the expected response");
            if (pending >= sizeof(reply))
                break;
            Sleep(10);
        } while (GetTickCount64() < end);
        Require(pending >= sizeof(reply), "timed out waiting for the response");

        DWORD length = 0;
        Require(ReadFile(pipe, reply, sizeof(reply), &length, nullptr) && length == sizeof(reply),
            "failed to read the response");
        const BYTE expected[28] = {
            'E', 'I', 'D', 'R', 1, 0, kind, 0, static_cast<BYTE>(status),
            static_cast<BYTE>(status >> 8), static_cast<BYTE>(status >> 16), static_cast<BYTE>(status >> 24)
        };
        if (std::memcmp(reply, expected, sizeof(expected)) != 0)
        {
            std::fprintf(logFile, "Reply type %u status %02x%02x%02x%02x; expected type %u status %lu\n",
                static_cast<unsigned>(reply[6]), static_cast<unsigned>(reply[11]),
                static_cast<unsigned>(reply[10]), static_cast<unsigned>(reply[9]),
                static_cast<unsigned>(reply[8]), static_cast<unsigned>(kind), status);
            Require(false, "response bytes differed");
        }
    }

    int CheckAdministratorLock()
    {
        if (EIDCheckLocalSystem() == ERROR_SUCCESS)
        {
            std::fprintf(stderr, "The administrator lock check must run outside SYSTEM.\n");
            return 1;
        }
        HANDLE outer = nullptr, inner = nullptr;
        const DWORD outerStatus = EIDLockEnrollment(&outer);
        const DWORD innerStatus = outerStatus == ERROR_SUCCESS ? EIDLockEnrollment(&inner) : outerStatus;
        const bool shared = outer && outer == inner;
        EIDUnlockEnrollment(inner);
        EIDUnlockEnrollment(outer);
        if (!shared || outerStatus != ERROR_SUCCESS || innerStatus != ERROR_SUCCESS)
        {
            std::fprintf(stderr, "Administrator could not acquire the same recursive lock (%lu, %lu).\n",
                outerStatus, innerStatus);
            return 1;
        }
        std::puts("Elevated administrator opened the SYSTEM-created enrollment lock recursively");
        return 0;
    }

    const wchar_t PinSmokeKey[] = L"EIDAuthentication Saved PIN smoke";

    void DeletePinSmokeKey()
    {
        NCRYPT_PROV_HANDLE provider = 0;
        NCRYPT_KEY_HANDLE key = 0;
        if (NCryptOpenStorageProvider(&provider, MS_PLATFORM_CRYPTO_PROVIDER, 0) != ERROR_SUCCESS)
            return;
        if (NCryptOpenKey(provider, &key, PinSmokeKey, 0, NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG) == ERROR_SUCCESS)
            NCryptDeleteKey(key, 0);
        NCryptFreeObject(provider);
    }

    // The real platform key: a sealed PIN opens only for its account, a corrupted one and
    // one without a key fail without reading as absent, and a read never creates the key.
    // Without a usable TPM 2.0 the PIN must stay in legacy form.
    int CheckPinSeal()
    {
        const uint8_t pin[] = { '2', 0, '4', 0, '6', 0, '8', 0 };
        uint8_t opened[EnrollmentPinTextMaxBytes];
        size_t size = 0;
        bool passed = false;
        DeletePinSmokeKey();
        {
            SavedPinKey key(PinSmokeKey);
            bool usable = false;
            const uint32_t probe = key.Probe(&usable);
            std::printf("TPM probe 0x%08X, usable TPM 2.0: %s\n", probe, usable ? "yes" : "no");

            uint8_t keyless[SealedPinSize] = { 0, 0, 1, 0 };
            const uint32_t keylessError = RevealSavedPin(key, 0x3e9, keyless, sizeof(keyless), opened, &size);
            std::printf("Opening a sealed PIN before the key exists: 0x%08X\n", keylessError);

            SavedPinField field = {};
            uint32_t error = probe ? probe : ProtectSavedPin(key, 0x3e9, pin, sizeof(pin), SavedPinForm::None, &field);
            if (error)
                std::printf("Saving a PIN failed: 0x%08X\n", error);
            else if (!usable)
                passed = !field.sealed && field.size == sizeof(pin) && keylessError && keylessError != SavedPinNotFound;
            else
            {
                passed = keylessError && keylessError != SavedPinNotFound && field.sealed &&
                    RevealSavedPin(key, 0x3e9, field.bytes, field.size, opened, &size) == 0 &&
                    size == sizeof(pin) && std::memcmp(opened, pin, size) == 0 &&
                    RevealSavedPin(key, 0x3ea, field.bytes, field.size, opened, &size) == SavedPinUnreadable;
                field.bytes[SealedPinHeaderSize + 17] ^= 1;
                error = RevealSavedPin(key, 0x3e9, field.bytes, field.size, opened, &size);
                std::printf("Opening a corrupted sealed PIN: 0x%08X\n", error);
                passed = passed && error && error != SavedPinNotFound;
            }
            SecureZeroMemory(opened, sizeof(opened));
        }
        DeletePinSmokeKey();
        std::puts(passed ? "Saved PIN protection smoke passed" : "Saved PIN protection smoke FAILED");
        return passed ? 0 : 1;
    }

    void RunExchange(LPCWSTR dll, const char* label, const std::vector<BYTE>& frame, DWORD expectedStatus,
        bool protectedAcl, bool rejectRemote = true)
    {
        std::fprintf(logFile, "Testing %s\n", label);
        std::fflush(logFile);

        PSECURITY_DESCRIPTOR descriptor = nullptr;
        LPCWSTR acl = protectedAcl ? L"O:SYG:SYD:P(A;;GA;;;SY)" : L"O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)";
        Require(ConvertStringSecurityDescriptorToSecurityDescriptorW(acl, SDDL_REVISION_1,
            &descriptor, nullptr), "ConvertStringSecurityDescriptor failed");

        SECURITY_ATTRIBUTES security{sizeof(security), descriptor, TRUE};
        const std::wstring prefix = L"\\\\.\\pipe\\EidProtectedIpcSmoke-" +
            std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
        Pipe request = CreatePipePair(prefix + L"-request", security, GENERIC_WRITE, rejectRemote);
        Pipe response = CreatePipePair(prefix + L"-reply", security, GENERIC_READ, rejectRemote);
        LocalFree(descriptor);
        HANDLE child = Launch(dll, request.server, response.server);
        CloseHandle(request.server);
        CloseHandle(response.server);

        const bool expectsReply = protectedAcl && rejectRemote;
        if (expectsReply)
        {
            CheckReply(response.client, 0, ERROR_SUCCESS);
            const DWORD size = static_cast<DWORD>(frame.size());
            DWORD written = 0;
            Require(WriteFile(request.client, frame.data(), 9, &written, nullptr) && written == 9,
                "writing the first fragment failed");
            Require(WriteFile(request.client, frame.data() + 9, size - 9, &written, nullptr)
                && written == size - 9, "writing the second fragment failed");
            CloseHandle(request.client);
            CheckReply(response.client, 1, expectedStatus);
        }

        Require(WaitForSingleObject(child, TimeoutMs) == WAIT_OBJECT_0, "rundll32 did not exit");
        if (!expectsReply)
            CloseHandle(request.client);
        DWORD pending = 0;
        Require(!PeekNamedPipe(response.client, nullptr, 0, nullptr, &pending, nullptr)
            && GetLastError() == ERROR_BROKEN_PIPE, "expected the reply pipe to close without additional bytes");

        CloseHandle(child);
        CloseHandle(response.client);
    }
}

int wmain(int argc, wchar_t** argv)
{
    if (argc == 2 && std::wcscmp(argv[1], L"--check-admin-lock") == 0)
        return CheckAdministratorLock();
    if (argc == 2 && std::wcscmp(argv[1], L"--check-pin-seal") == 0)
        return CheckPinSeal();
    if (argc != 3 || _wfopen_s(&logFile, argv[2], L"w") != 0)
        return 2;

    CheckLsaReplacement();
    const std::vector<BYTE> inspect = InspectFrame();
    RunExchange(argv[1], "valid inspect with a synthetic missing account", inspect, NERR_UserNotFound, true);
    std::vector<BYTE> cryptedExport = inspect;
    cryptedExport[6] = 5;
    cryptedExport[8] += 32;
    cryptedExport.insert(cryptedExport.end(), 32, 0x25);
    RunExchange(argv[1], "crypted export without an expiry", cryptedExport, ERROR_INVALID_DATA, true);
    AppendExpiry(cryptedExport);
    RunExchange(argv[1], "crypted export with a synthetic missing account", cryptedExport, NERR_UserNotFound, true);

    std::vector<BYTE> activation = inspect;
    activation[6] = 4;
    activation[8] += 48;
    activation.insert(activation.end(), 48, 0x25);
    RunExchange(argv[1], "activation with a synthetic missing account", activation, NERR_UserNotFound, true);
    std::vector<BYTE> stage = activation;
    stage[6] = 3;
    // A type-1 record stands for a cleartext credential. The contents are synthetic.
    stage[16] = 41;
    stage[8] += stage[16];
    stage.insert(stage.end(), 41, 0);
    stage[stage.size() - 41] = 1;
    AppendExpiry(stage);
    stage[8] += 34;
    stage.insert(stage.end(), 32, 0x25);
    stage.insert(stage.end(), {'{', '}'});
    RunExchange(argv[1], "stage refusing a synthetic cleartext record", stage, ERROR_INVALID_DATA, true);
    std::vector<BYTE> recover = inspect;
    recover[6] = 6;
    RunExchange(argv[1], "recovery with a synthetic missing account", recover, NERR_UserNotFound, true);
    std::vector<BYTE> truncated = inspect;
    truncated.pop_back();
    RunExchange(argv[1], "truncated request", truncated, ERROR_INVALID_DATA, true);
    std::vector<BYTE> trailing = inspect;
    trailing.push_back(0);
    RunExchange(argv[1], "valid frame followed by a trailing byte", trailing, ERROR_INVALID_DATA, true);
    RunExchange(argv[1], "pipe ACL allows another principal", inspect, 0, false);
    RunExchange(argv[1], "pipe lacks remote-client refusal policy", inspect, 0, true, false);

    std::fprintf(logFile, "Protected enrollment Windows IPC smoke passed\n");
    std::fclose(logFile);
    return 0;
}
