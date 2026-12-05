using Microsoft.Win32;
using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Ats.BadgeTransfer
{
    internal sealed class EndpointService : ServiceBase
    {
        private static readonly string[] PackageFiles =
        {
            "Invoke-StationTransfer.ps1", "Assert-TransferStorageProtected.ps1",
            "EnvelopeFunctions.ps1", "EidStationSigningKey.psm1",
            "EidTransferOffer.psm1", "EidTransferJournal.psm1", "station-policy.json"
        };
        private readonly string package = AppDomain.CurrentDomain.BaseDirectory;
        private readonly SemaphoreSlim transferActivity = new SemaphoreSlim(1, 1);
        private CancellationTokenSource stopping;
        private EndpointPipeServer pipe;
        private Task serving;
        private Task maintaining;
        private long assignment;
        private string targetStation;

        private EndpointService()
        {
            ServiceName = EndpointPipeClient.ServiceName;
            AutoLog = false;
            CanStop = true;
        }

        public static int Main(string[] args)
        {
            if (args.Length != 0)
                return 2;
            ServiceBase.Run(new EndpointService());
            return 0;
        }

        protected override void OnStart(string[] args)
        {
            using (var identity = WindowsIdentity.GetCurrent())
                if (!identity.IsSystem)
                    throw new UnauthorizedAccessException("The endpoint requires its local service identity.");
            using (var configuration = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\ATS\BadgeTransfer"))
            {
                if (configuration == null)
                    throw new InvalidOperationException("The protected endpoint configuration is missing.");
                string caller = configuration.GetValue("SshCallerSid") as string;
                string id = configuration.GetValue("AssignmentId") as string;
                targetStation = configuration.GetValue("TargetStation", EndpointRequest.DefaultTargetStation) as string;
                if (caller == null || !long.TryParse(id, NumberStyles.None, CultureInfo.InvariantCulture, out assignment) ||
                    assignment < 1 || assignment > 9999999999 || !EndpointRequest.IsSupportedTarget(targetStation))
                    throw new InvalidOperationException("The protected endpoint configuration is invalid.");
                var sid = new SecurityIdentifier(caller);
                if (!sid.IsAccountSid())
                    throw new InvalidOperationException("The SSH caller must be a Windows account.");
                foreach (string file in PackageFiles)
                    VerifyFile(file, configuration.GetValue("SHA256-" + file) as string);
                BoundEnrollmentStorage.RecoverInterruptedWork();
                RecipientKeyMaintenance.SweepMachine();
                pipe = new EndpointPipeServer(EndpointPipeServer.ProductionName, sid, RunHandlerAsync,
                    TimeSpan.FromSeconds(38));
            }
            stopping = new CancellationTokenSource();
            serving = ListenAsync(stopping.Token);
            maintaining = MaintainRecipientsAsync(stopping.Token);
        }

        private void VerifyFile(string name, string expected)
        {
            string path = Path.Combine(package, name);
            if (expected == null || !Regex.IsMatch(expected, @"\A[0-9a-f]{64}\z") ||
                (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new UnauthorizedAccessException("Endpoint package verification failed.");
            using (var input = File.OpenRead(path))
            using (var sha = SHA256.Create())
            {
                string actual = BitConverter.ToString(sha.ComputeHash(input)).Replace("-", "").ToLowerInvariant();
                if (!String.Equals(actual, expected, StringComparison.Ordinal))
                    throw new UnauthorizedAccessException("Endpoint package verification failed.");
            }
        }

        private async Task ListenAsync(CancellationToken cancel)
        {
            while (!cancel.IsCancellationRequested)
            {
                try { await pipe.ServeOneAsync(cancel).ConfigureAwait(false); continue; }
                catch (Exception error) { RecordFailure("pipe", error); }
                if (!cancel.IsCancellationRequested)
                    await Task.Delay(100, cancel).ConfigureAwait(false);
            }
        }

        private async Task MaintainRecipientsAsync(CancellationToken cancel)
        {
            while (!cancel.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(30), cancel).ConfigureAwait(false);
                await transferActivity.WaitAsync(cancel).ConfigureAwait(false);
                try { RecipientKeyMaintenance.SweepMachine(); }
                catch (Exception error) { RecordFailure("recipient-maintenance", error); }
                finally { transferActivity.Release(); }
            }
        }

        private async Task<byte[]> RunHandlerAsync(byte[] request, CancellationToken cancel)
        {
            await transferActivity.WaitAsync(cancel).ConfigureAwait(false);
            try
            {
                RecipientKeyMaintenance.SweepMachine();
                return await RunVerifiedHandlerAsync(request, cancel).ConfigureAwait(false);
            }
            finally { transferActivity.Release(); }
        }

        private async Task<byte[]> RunVerifiedHandlerAsync(byte[] request, CancellationToken cancel)
        {
            EndpointRequest.Parse(request, Environment.MachineName.ToUpperInvariant(), assignment, targetStation);
            using (var configuration = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\ATS\BadgeTransfer"))
                foreach (string file in PackageFiles)
                    VerifyFile(file, configuration == null ? null : configuration.GetValue("SHA256-" + file) as string);
            string script = Path.Combine(package, "Invoke-StationTransfer.ps1");
            string powerShell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
            var options = new ProcessStartInfo(powerShell,
                "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File \"" + script + "\"")
            {
                UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = package,
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
            };
            BoundEnrollmentStorage.RecoverInterruptedWork();
            using (var job = new EndpointProcessJob())
            using (var child = Process.Start(options))
            using (cancel.Register(() => Terminate(child)))
            {
                // Discard the handler's stderr. It is never forwarded to the SSH client.
                var discardErrors = child.StandardError.BaseStream.CopyToAsync(Stream.Null);
                byte[] reply;
                try
                {
                    // No request is sent until the handler and its future native
                    // children are covered by cleanup even if this service exits.
                    job.Attach(child);
                    await TransferFrame.WriteAsync(child.StandardInput.BaseStream, request, cancel).ConfigureAwait(false);
                    child.StandardInput.Close();
                    reply = await TransferFrame.ReadAsync(child.StandardOutput.BaseStream, cancel).ConfigureAwait(false);
                    var extra = new byte[1];
                    if (await child.StandardOutput.BaseStream.ReadAsync(extra, 0, 1, cancel).ConfigureAwait(false) != 0)
                        throw new InvalidDataException("Unexpected handler output.");
                    if (!child.WaitForExit(2000) || child.ExitCode != 0)
                        throw new IOException("Badge transfer handler failed.");
                }
                catch (Exception error)
                {
                    RecordFailure("handler", error);
                    throw;
                }
                finally
                {
                    Terminate(child);
                    job.Stop();
                    BoundEnrollmentStorage.RecoverInterruptedWork();
                }
                await discardErrors.ConfigureAwait(false);
                return reply;
            }
        }

        private static void RecordFailure(string stage, Exception error)
        {
            // The installer protects the state directory. Record only exception
            // category and boundary, never error text, arguments or payload.
            try
            {
                string log = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    @"ATS\BadgeTransfer\state\endpoint-diagnostics.log");
                if (new FileInfo(log).Exists && new FileInfo(log).Length >= 65536)
                    return;
                File.AppendAllText(log, DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture)
                    + " " + stage + " " + error.GetType().Name + Environment.NewLine);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        private static void Terminate(Process child)
        {
            try { if (!child.HasExited) child.Kill(); }
            catch (InvalidOperationException) { }
            catch (System.ComponentModel.Win32Exception) { }
        }

        protected override void OnStop()
        {
            if (stopping == null)
                return;
            stopping.Cancel();
            pipe.Dispose();
            try { Task.WaitAll(new[] { serving, maintaining }, 5000); }
            catch (AggregateException) { }
            stopping.Dispose();
        }
    }
}
