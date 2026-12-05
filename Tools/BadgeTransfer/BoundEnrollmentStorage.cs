using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Ats.BadgeTransfer
{
    public delegate byte[] EnrollmentSealer(byte[] validatedEnrollment);

    // Called only by the local transfer service after signed peer and active
    // assignment checks. There is no general-purpose export command here.
    public static class BoundEnrollmentStorage
    {
        private const uint DisabledOrLocked = 0x0002 | 0x0010;
        private const uint NormalAccount = 0x0200;
        private static readonly SecurityIdentifier SystemSid =
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        private const string WorkPrefix = "ATS-BadgeTransfer-";
        private const string CopyName = "enrollment.eidcard";
        private static string WorkRoot
        {
            get
            {
                return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    @"ATS\BadgeTransfer\state");
            }
        }

        private enum NativeOperation { Readiness, Export, Import }

        public static void RequireLocalAccount(string name, string approvedSid)
        {
            if (!EnrollmentCopy.IsSupportedAccount(name) || String.IsNullOrEmpty(approvedSid))
                throw new UnauthorizedAccessException("No approved local Windows account.");
            var expected = new SecurityIdentifier(approvedSid);
            if (!expected.IsAccountSid() || expected.Value != approvedSid)
                throw new UnauthorizedAccessException("Invalid approved Windows SID.");

            IntPtr buffer;
            uint result = NetUserGetInfo(null, name, 23, out buffer);
            try
            {
                if (result != 0 || buffer == IntPtr.Zero)
                    throw new UnauthorizedAccessException("Approved Windows account is unavailable.");
                var account = (UserInfo23)Marshal.PtrToStructure(buffer, typeof(UserInfo23));
                if ((account.Flags & NormalAccount) == 0 || (account.Flags & DisabledOrLocked) != 0 ||
                    account.Sid == IntPtr.Zero || !expected.Equals(new SecurityIdentifier(account.Sid)) ||
                    !String.Equals(Marshal.PtrToStringUni(account.Name), name, StringComparison.OrdinalIgnoreCase))
                    throw new UnauthorizedAccessException("Local Windows account does not match its approval.");
            }
            finally { if (buffer != IntPtr.Zero) NetApiBufferFree(buffer); }
        }

        public static byte[] Seal(string sourceAccount, string sourceSid, byte[] certificateSha256,
            EnrollmentSealer sealForVerifiedRecipient, CancellationToken cancel)
        {
            RequireSystem();
            RequireLocalAccount(sourceAccount, sourceSid);
            RequireCertificatePin(certificateSha256);
            if (sealForVerifiedRecipient == null)
                throw new ArgumentNullException("sealForVerifiedRecipient");
            cancel.ThrowIfCancellationRequested();
            string directory = NewPrivateDirectory();
            string copyFile = Path.Combine(directory, CopyName);
            byte[] copy = null;
            try
            {
                // The caller's sealing delegate can be a PowerShell scriptblock.
                // Keep it on the invoking runspace thread.
                if (!HasUsableEnrollmentAsync(sourceAccount, sourceSid, cancel).GetAwaiter().GetResult())
                    throw new InvalidDataException("Windows enrollment is missing, has no saved PIN, or needs a refresh.");
                RunNativeAsync(NativeOperation.Export, sourceAccount, null, copyFile, cancel).GetAwaiter().GetResult();
                copy = ReadBoundedFile(copyFile, EnrollmentCopy.MaxLength);
                EnrollmentCopy.Validate(copy, sourceAccount, certificateSha256);
                RequireLocalAccount(sourceAccount, sourceSid);
                cancel.ThrowIfCancellationRequested();
                byte[] sealedCopy = sealForVerifiedRecipient(copy);
                if (sealedCopy == null || sealedCopy.Length == 0 || Object.ReferenceEquals(sealedCopy, copy))
                    throw new InvalidDataException("The native enrollment was not sealed.");
                return sealedCopy;
            }
            finally
            {
                if (copy != null) Array.Clear(copy, 0, copy.Length);
                RemoveWorkDirectory(directory, SystemSid);
            }
        }

        public static async Task InstallAsync(byte[] decryptedCopy, string sourceAccount, string targetAccount,
            string targetSid, byte[] certificateSha256, CancellationToken cancel)
        {
            string directory = null;
            string copyFile = null;
            try
            {
                RequireSystem();
                EnrollmentCopy.Validate(decryptedCopy, sourceAccount, certificateSha256);
                RequireLocalAccount(targetAccount, targetSid);
                cancel.ThrowIfCancellationRequested();
                directory = NewPrivateDirectory();
                copyFile = Path.Combine(directory, CopyName);
                string outcomeFile = Path.Combine(directory, "outcome.txt");
                using (var file = new FileStream(copyFile, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    file.Write(decryptedCopy, 0, decryptedCopy.Length);
                // Recheck immediately before asking EID to write to the local account.
                RequireLocalAccount(targetAccount, targetSid);
                await RunNativeAsync(NativeOperation.Import, targetAccount, copyFile, outcomeFile, cancel).ConfigureAwait(false);
                string outcome = Encoding.UTF8.GetString(ReadBoundedFile(outcomeFile, 512)).Trim();
                if (!String.Equals(outcome, "OK " + targetAccount, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("Windows did not confirm the enrollment write.");
            }
            finally
            {
                if (decryptedCopy != null) Array.Clear(decryptedCopy, 0, decryptedCopy.Length);
                if (directory != null) RemoveWorkDirectory(directory, SystemSid);
            }
        }

        public static async Task<bool> HasUsableEnrollmentAsync(string account, string approvedSid, CancellationToken cancel)
        {
            RequireSystem();
            RequireLocalAccount(account, approvedSid);
            cancel.ThrowIfCancellationRequested();
            string directory = NewPrivateDirectory();
            try
            {
                string output = Path.Combine(directory, "readiness.txt");
                await RunNativeAsync(NativeOperation.Readiness, account, null, output, cancel).ConfigureAwait(false);
                var rid = UInt32.Parse(approvedSid.Substring(approvedSid.LastIndexOf('-') + 1),
                    NumberStyles.None, CultureInfo.InvariantCulture);
                return IsReady(Encoding.UTF8.GetString(ReadBoundedFile(output, 65536)), account, rid);
            }
            finally { RemoveWorkDirectory(directory, SystemSid); }
        }

        internal static bool IsReady(string status, string account, uint rid)
        {
            bool found = false;
            bool ready = false;
            foreach (string line in status.Split(new[] { "\r\n" }, StringSplitOptions.RemoveEmptyEntries))
            {
                string[] fields = line.Split('\t');
                if (fields.Length == 0 || !String.Equals(fields[0], account, StringComparison.OrdinalIgnoreCase))
                    continue;
                uint observedRid;
                if (found || fields.Length != 4 || !fields[1].StartsWith("0x", StringComparison.Ordinal) ||
                    !UInt32.TryParse(fields[1].Substring(2), NumberStyles.AllowHexSpecifier,
                        CultureInfo.InvariantCulture, out observedRid) || observedRid != rid)
                    return false;
                found = true;
                ready = fields[2] == "saved" && fields[3] == "card";
            }
            return ready;
        }

        private static void RequireSystem()
        {
            using (var identity = WindowsIdentity.GetCurrent())
                if (!SystemSid.Equals(identity.User))
                    throw new UnauthorizedAccessException("The Windows enrollment store requires the local service.");
        }

        private static void RequireCertificatePin(byte[] digest)
        {
            if (digest == null || digest.Length != 32)
                throw new InvalidDataException("Invalid approved badge certificate fingerprint.");
        }

        private static string NewPrivateDirectory()
        {
            RequireWorkRoot(WorkRoot);
            string path = Path.Combine(WorkRoot, WorkPrefix + Guid.NewGuid().ToString("N"));
            var security = new DirectorySecurity();
            security.SetOwner(SystemSid);
            security.SetAccessRuleProtection(true, false);
            foreach (var sid in new[] { SystemSid, new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null) })
                security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            DirectoryInfo directory = Directory.CreateDirectory(path, security);
            if ((directory.Attributes & FileAttributes.ReparsePoint) != 0 ||
                !SystemSid.Equals(directory.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier))))
                throw new IOException("The endpoint work directory is outside its protected storage.");
            return path;
        }

        private static byte[] ReadBoundedFile(string path, int limit)
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Unexpected endpoint file type.");
            using (var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (input.Length < 1 || input.Length > limit)
                    throw new InvalidDataException("Unexpected endpoint file length.");
                var data = new byte[input.Length];
                int offset = 0;
                while (offset < data.Length)
                {
                    int n = input.Read(data, offset, data.Length - offset);
                    if (n == 0) throw new EndOfStreamException();
                    offset += n;
                }
                return data;
            }
        }

        internal static void RecoverInterruptedWork()
        {
            RequireSystem();
            CleanWorkDirectories(WorkRoot, SystemSid);
        }

        private static void RequireWorkRoot(string root)
        {
            const FileAttributes mask = FileAttributes.Directory | FileAttributes.ReparsePoint;
            if ((File.GetAttributes(root) & mask) != FileAttributes.Directory)
                throw new IOException("Enrollment work requires the protected state directory.");
        }

        internal static void CleanWorkDirectories(string root, SecurityIdentifier owner)
        {
            RequireWorkRoot(root);
            foreach (string path in Directory.EnumerateFileSystemEntries(root, WorkPrefix + "*"))
            {
                string name = Path.GetFileName(path);
                Guid id;
                if (name.StartsWith(WorkPrefix, StringComparison.Ordinal)
                    && Guid.TryParseExact(name.Substring(WorkPrefix.Length), "N", out id))
                    RemoveWorkDirectory(path, owner);
            }
        }

        private static void RemoveWorkDirectory(string directory, SecurityIdentifier owner)
        {
            RequireWorkRoot(directory);
            var folder = new DirectoryInfo(directory);
            if (!owner.Equals(folder.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier))))
                throw new UnauthorizedAccessException("Unexpected enrollment workspace owner.");

            string[] files = Directory.GetFileSystemEntries(directory);
            foreach (string path in files)
            {
                string name = Path.GetFileName(path);
                if ((name != CopyName && name != "outcome.txt" && name != "readiness.txt")
                    || (File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
                    throw new IOException("Unexpected enrollment workspace entry.");
            }
            foreach (string path in files)
            {
                try
                {
                    if (Path.GetFileName(path) == CopyName)
                        OverwriteEnrollmentCopy(path);
                }
                finally { File.Delete(path); }
            }
            Directory.Delete(directory);
        }

        private static void OverwriteEnrollmentCopy(string path)
        {
            // Best effort on the underlying storage. BitLocker protects offline copies.
            using (var file = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None))
            {
                if (file.Length > EnrollmentCopy.MaxLength)
                    return;
                byte[] zeros = new byte[file.Length];
                file.Write(zeros, 0, zeros.Length);
                file.Flush(true);
            }
        }

        private static async Task RunNativeAsync(NativeOperation operation, string account, string input, string output,
            CancellationToken cancel)
        {
            string system = Environment.SystemDirectory;
            string dll = Path.Combine(system, "EIDAuthenticationPackage.dll");
            if (!File.Exists(dll)) throw new FileNotFoundException("EID enrollment provider is unavailable.");
            string entryPoint;
            switch (operation)
            {
                case NativeOperation.Readiness: entryPoint = "ListAutoLogonPins"; break;
                case NativeOperation.Export: entryPoint = "ExportUserCard"; break;
                case NativeOperation.Import: entryPoint = "ImportUserCard"; break;
                default: throw new ArgumentOutOfRangeException("operation");
            }
            var options = new ProcessStartInfo(Path.Combine(system, "rundll32.exe"),
                "\"" + dll + "\"," + entryPoint)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = system
            };
            options.EnvironmentVariables["EID_AUTOLOGON_USER"] = account;
            options.EnvironmentVariables["EID_AUTOLOGON_OUT"] = output;
            options.EnvironmentVariables.Remove("EID_AUTOLOGON_IN");
            options.EnvironmentVariables.Remove("EID_AUTOLOGON_WITHPIN");
            if (operation == NativeOperation.Export) options.EnvironmentVariables["EID_AUTOLOGON_WITHPIN"] = "1";
            if (operation == NativeOperation.Import) options.EnvironmentVariables["EID_AUTOLOGON_IN"] = input;
            using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancel))
            {
                timeout.CancelAfter(TimeSpan.FromSeconds(12));
                using (var process = Process.Start(options))
                {
                    try
                    {
                        while (!process.HasExited)
                            await Task.Delay(100, timeout.Token).ConfigureAwait(false);
                        if (process.ExitCode != 0)
                            throw new IOException("Windows enrollment operation failed.");
                    }
                    finally
                    {
                        if (!process.HasExited)
                        {
                            process.Kill();
                            if (!process.WaitForExit(2000))
                                throw new IOException("Windows enrollment operation requires reconciliation.");
                        }
                    }
                }
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct UserInfo23
        {
            internal IntPtr Name, FullName, Comment;
            internal uint Flags;
            internal IntPtr Sid;
        }

        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern uint NetUserGetInfo(string server, string user, uint level, out IntPtr buffer);

        [DllImport("netapi32.dll")]
        private static extern uint NetApiBufferFree(IntPtr buffer);
    }
}
