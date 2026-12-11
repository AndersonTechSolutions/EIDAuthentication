# Protected enrollment IPC version 1

`EIDAuthenticationPackage.dll` exports `ProtectedEnrollmentV1` with the
rundll32 ABI `extern "C" void CALLBACK ProtectedEnrollmentV1(HWND, HINSTANCE,
LPSTR, int)`. Pass the installed DLL's absolute path followed by
`,ProtectedEnrollmentV1` to the system's `rundll32.exe`. The export requires an
empty arguments string and a LocalSystem process with no thread impersonation.
Invoke it once per request. The command line carries only the DLL path and export
name.

## Broker setup

The trusted local broker runs as LocalSystem without impersonation. It creates
two distinct local named-pipe instances with unique names and the security
descriptor `O:SYG:SYD:P(A;;GA;;;SY)`. Use `PIPE_ACCESS_DUPLEX` and
`FILE_FLAG_FIRST_PIPE_INSTANCE`, a single instance per name, and
`PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS`.
The two server handles use synchronous I/O. The broker connects locally to the
request pipe with write access and to the reply pipe with read access. Keep
the client handles private to the broker process.

The broker directs the inheritable request and reply server handles to
`STARTUPINFOEX`'s `hStdInput` and `hStdOutput`, respectively, with
`STARTF_USESTDHANDLES`. Use `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` to restrict
inheritance to the child's standard handles and launch `rundll32.exe` with
`EXTENDED_STARTUPINFO_PRESENT` and `bInheritHandles=TRUE`. The broker closes
its copies of the server handles after launch. The DLL checks that each inherited
handle is a blocking byte-mode pipe server handle with exactly one possible
instance, rejects remote clients at the pipe level, and is owned by LocalSystem
with access limited to LocalSystem. It also
requires both clients to be local and connected from the same separate
LocalSystem process. The DLL clears inheritance on the two accepted handles
before processing the request.

Read the complete ready record before sending any request bytes. Write one
complete request and close the request client handle to signal end of stream.
Read the complete result from the reply pipe. The DLL waits for end of stream
before processing the request and rejects additional bytes. The broker should
use a deadline, including while writing the request and waiting for the result.
The trusted broker holds both client handles open through the ready handshake
and keeps the reply handle open until it reads a result or ends the exchange.

## Request frame

Integers are unsigned and little-endian. The frame has a 24-byte header
followed by precisely the specified body.

| Header offset | Bytes | Field |
| --- | --- | --- |
| 0 | 4 | ASCII magic `EIDP` |
| 4 | 2 | Version `1` |
| 6 | 2 | Operation `1` inspect or `2` commit |
| 8 | 4 | Body byte length |
| 12 | 2 | Account length in UTF-16 code units, 1 to 256 |
| 14 | 2 | PIN length in UTF-16 code units, 0 for inspect and 1 to 64 for commit |
| 16 | 4 | Credential byte length, 0 for inspect and 1 to 65,374 for commit |
| 20 | 4 | Reserved, zero |

Both operations start the body with the unqualified local account name in
UTF-16LE, then the 28-byte binary Windows account SID. The SID has five
sub-authorities and the `S-1-5-21` prefix. Inspect ends there. Commit then
appends these fields in order.

| Bytes | Field |
| --- | --- |
| 16 | Expected revision, as returned by an earlier inspect or commit |
| 32 | Expected SHA-256 digest of the certificate's DER encoding |
| As declared | Existing EID stored-credential payload |
| Twice the declared PIN length | UTF-16LE PIN |

String lengths exclude a terminator. Embedded NULs and malformed UTF-16 are
invalid. The body length must equal the sum of its fields. The frame limit is
66,114 bytes including the header. Commit requires the expected SID to match
the resolved local account and the expected certificate digest and revision
to match storage validation. The zero revision is reserved for an account
with no existing enrollment. The credential and PIN stay in process memory
and private pipe buffers during the exchange. On a computer with a usable TPM
2.0, the DLL seals the PIN with the TPM before it writes the record, as
described in [HOW-IT-WORKS.md](HOW-IT-WORKS.md). It refuses to replace a sealed
PIN with an unprotected one. If a sealed PIN would exceed the record size limit,
the record points to a local LSA secret containing only its ciphertext.

## Ready and result records

Each response is exactly 28 bytes.

| Offset | Bytes | Field |
| --- | --- | --- |
| 0 | 4 | ASCII magic `EIDR` |
| 4 | 2 | Version `1` |
| 6 | 2 | Record type `0` ready or `1` result |
| 8 | 4 | Windows status, zero for success |
| 12 | 16 | Current revision on successful inspect, new revision on successful commit, or zero for ready or failure |

Before authentication succeeds the DLL sends no records. Invalid, truncated,
oversized, and trailing request data produce an invalid-data result when the
reply pipe is available. The response contains status and revision only. A
missing or incomplete result leaves the outcome unknown. Inspect again before
deciding whether to retry a commit. Use the protocol result to determine
success because the rundll32 process exit code does not carry the result.
