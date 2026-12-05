using Microsoft.Win32.SafeHandles;
using System;
using System.ComponentModel;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Ats.BadgeTransfer
{
    public static class TransferFrame
    {
        public const int MaxLength = 410000;

        public static async Task<byte[]> ReadAsync(Stream stream, CancellationToken cancel)
        {
            var header = new byte[4];
            await ReadExactlyAsync(stream, header, cancel).ConfigureAwait(false);
            int size = header[0] << 24 | header[1] << 16 | header[2] << 8 | header[3];
            Validate(size);
            var body = new byte[size];
            await ReadExactlyAsync(stream, body, cancel).ConfigureAwait(false);
            return body;
        }

        public static async Task WriteAsync(Stream stream, byte[] body, CancellationToken cancel)
        {
            Validate(body.Length);
            int size = body.Length;
            var header = new byte[] { (byte)(size >> 24), (byte)(size >> 16), (byte)(size >> 8), (byte)size };
            await stream.WriteAsync(header, 0, header.Length, cancel).ConfigureAwait(false);
            await stream.WriteAsync(body, 0, size, cancel).ConfigureAwait(false);
            await stream.FlushAsync(cancel).ConfigureAwait(false);
        }

        private static void Validate(int size)
        {
            if (size <= 0 || size > MaxLength)
                throw new InvalidDataException("Invalid badge transfer frame length.");
        }

        private static async Task ReadExactlyAsync(Stream stream, byte[] bytes, CancellationToken cancel)
        {
            int offset = 0;
            while (offset < bytes.Length)
            {
                int count = await stream.ReadAsync(bytes, offset, bytes.Length - offset, cancel).ConfigureAwait(false);
                if (count == 0)
                    throw new EndOfStreamException();
                offset += count;
            }
        }
    }

    public sealed class EndpointPipeServer : IDisposable
    {
        public const string ProductionName = "ats-badge-transfer-v1";
        internal const PipeAccessRights ClientAccess = PipeAccessRights.ReadData | PipeAccessRights.WriteData
            | PipeAccessRights.ReadAttributes | PipeAccessRights.Synchronize;

        private readonly NamedPipeServerStream pipe;
        private readonly SecurityIdentifier allowedCaller;
        private readonly Func<byte[], CancellationToken, Task<byte[]>> process;
        private readonly TimeSpan requestTimeout;

        public EndpointPipeServer(string pipeName, SecurityIdentifier caller,
            Func<byte[], CancellationToken, Task<byte[]>> handler, TimeSpan timeout)
        {
            if (!Regex.IsMatch(pipeName, @"\A[a-z0-9-]{1,64}\z"))
                throw new ArgumentException("Invalid pipe name.", "pipeName");
            if (caller == null || handler == null)
                throw new ArgumentException("A caller SID and handler are required.");
            if (timeout <= TimeSpan.Zero || timeout > TimeSpan.FromMinutes(2))
                throw new ArgumentOutOfRangeException("timeout");
            allowedCaller = caller;
            process = handler;
            requestTimeout = timeout;
            pipe = CreateRestrictedPipe(pipeName, caller);
        }

        public async Task ServeOneAsync(CancellationToken stopping)
        {
            // The service keeps the first-instance handle open across requests.
            // Cancellation closes it and stops the service.
            using (stopping.Register(Dispose))
            {
                await pipe.WaitForConnectionAsync(stopping).ConfigureAwait(false);
                try
                {
                    using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stopping))
                    {
                        deadline.CancelAfter(requestTimeout);
                        CancellationToken cancel = deadline.Token;
                        // Disconnecting a slow client must also unblock a Windows pipe read.
                        using (cancel.Register(Disconnect))
                        {
                            byte[] request = await TransferFrame.ReadAsync(pipe, cancel).ConfigureAwait(false);
                            AuthorizeCaller();
                            cancel.ThrowIfCancellationRequested();
                            byte[] response = await process(request, cancel).ConfigureAwait(false);
                            cancel.ThrowIfCancellationRequested();
                            await TransferFrame.WriteAsync(pipe, response, cancel).ConfigureAwait(false);
                            // The bridge closes its end after reading the reply. Waiting
                            // for EOF avoids discarding buffered bytes on Disconnect.
                            var extra = new byte[1];
                            if (await pipe.ReadAsync(extra, 0, 1, cancel).ConfigureAwait(false) != 0)
                                throw new InvalidDataException("Only one request is allowed per pipe connection.");
                        }
                    }
                }
                finally { Disconnect(); }
            }
        }

        private void AuthorizeCaller()
        {
            bool allowed = false;
            // Windows exposes the caller's token after the first read. Impersonate
            // only for identity inspection. The handler uses the service identity.
            pipe.RunAsClient(() =>
            {
                using (var identity = WindowsIdentity.GetCurrent(true))
                    allowed = identity != null && allowedCaller.Equals(identity.User);
            });
            if (!allowed)
                throw new UnauthorizedAccessException("Badge transfer caller refused.");
        }

        private void Disconnect()
        {
            try
            {
                if (pipe.IsConnected)
                    pipe.Disconnect();
            }
            catch (InvalidOperationException) { }
            catch (IOException) { }
        }

        private static NamedPipeServerStream CreateRestrictedPipe(string name, SecurityIdentifier caller)
        {
            var security = new PipeSecurity();
            security.SetAccessRuleProtection(true, false);
            using (var owner = WindowsIdentity.GetCurrent())
            {
                security.AddAccessRule(new PipeAccessRule(owner.User, PipeAccessRights.FullControl, AccessControlType.Allow));
                // Avoid generic write: it includes the right to create pipe instances.
                security.AddAccessRule(new PipeAccessRule(caller, ClientAccess, AccessControlType.Allow));
            }
            byte[] descriptor = security.GetSecurityDescriptorBinaryForm();
            var pin = GCHandle.Alloc(descriptor, GCHandleType.Pinned);
            try
            {
                var attributes = new Native.SecurityAttributes
                {
                    Size = Marshal.SizeOf(typeof(Native.SecurityAttributes)),
                    Descriptor = pin.AddrOfPinnedObject()
                };
                SafePipeHandle handle = Native.CreateNamedPipe(
                    @"\\.\pipe\" + name, Native.DuplexOverlappedFirst, Native.RejectRemoteClients,
                    1, 16384, 16384, 0, ref attributes);
                if (handle.IsInvalid)
                {
                    int error = Marshal.GetLastWin32Error();
                    handle.Dispose();
                    throw new Win32Exception(error);
                }
                try { return new NamedPipeServerStream(PipeDirection.InOut, true, false, handle); }
                catch { handle.Dispose(); throw; }
            }
            finally { pin.Free(); }
        }

        public void Dispose() { pipe.Dispose(); }
    }

    public static class EndpointPipeClient
    {
        public const string ServiceName = "AtsBadgeTransfer";

        public static Task<byte[]> ExchangeWithServiceAsync(byte[] request, CancellationToken cancel)
        {
            return ExchangeAsync(EndpointPipeServer.ProductionName, GetRunningServicePid, request, cancel);
        }

        internal static async Task<byte[]> ExchangeAsync(string name, Func<uint> runningServicePid,
            byte[] request, CancellationToken cancel)
        {
            using (var pipe = new NamedPipeClientStream(".", name, EndpointPipeServer.ClientAccess,
                PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None))
            using (cancel.Register(pipe.Dispose))
            {
                await pipe.ConnectAsync(4000, cancel).ConfigureAwait(false);
                uint actualPid;
                if (!Native.GetNamedPipeServerProcessId(pipe.SafePipeHandle, out actualPid) ||
                    actualPid == 0 || actualPid != runningServicePid())
                    throw new UnauthorizedAccessException("The pipe server does not match the badge transfer service.");
                await TransferFrame.WriteAsync(pipe, request, cancel).ConfigureAwait(false);
                return await TransferFrame.ReadAsync(pipe, cancel).ConfigureAwait(false);
            }
        }

        private static uint GetRunningServicePid()
        {
            IntPtr manager = Native.OpenSCManager(null, null, 1); // SC_MANAGER_CONNECT
            if (manager == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                IntPtr service = Native.OpenService(manager, ServiceName, 4); // SERVICE_QUERY_STATUS
                if (service == IntPtr.Zero)
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                try
                {
                    Native.ServiceStatusProcess status;
                    int needed;
                    if (!Native.QueryServiceStatusEx(service, 0, out status,
                        Marshal.SizeOf(typeof(Native.ServiceStatusProcess)), out needed))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    if (status.CurrentState != 4 || status.ProcessId == 0) // SERVICE_RUNNING
                        throw new UnauthorizedAccessException("The badge transfer service is not running.");
                    return status.ProcessId;
                }
                finally { Native.CloseServiceHandle(service); }
            }
            finally { Native.CloseServiceHandle(manager); }
        }
    }

    internal static class Native
    {
        internal const uint DuplexOverlappedFirst = 0x40080003;
        internal const uint RejectRemoteClients = 8;

        [StructLayout(LayoutKind.Sequential)]
        internal struct SecurityAttributes
        {
            internal int Size;
            internal IntPtr Descriptor;
            internal int InheritHandle;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct ServiceStatusProcess
        {
            internal uint ServiceType, CurrentState, ControlsAccepted, Win32ExitCode, ServiceExitCode;
            internal uint CheckPoint, WaitHint, ProcessId, Flags;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern SafePipeHandle CreateNamedPipe(string name, uint openMode, uint pipeMode,
            uint maxInstances, uint outSize, uint inSize, uint defaultTimeout, ref SecurityAttributes attributes);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern IntPtr OpenSCManager(string machine, string database, uint access);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern IntPtr OpenService(IntPtr manager, string name, uint access);

        [DllImport("advapi32.dll", SetLastError = true)]
        internal static extern bool QueryServiceStatusEx(IntPtr service, int level, out ServiceStatusProcess status,
            int size, out int needed);

        [DllImport("advapi32.dll")]
        internal static extern bool CloseServiceHandle(IntPtr handle);
    }
}
