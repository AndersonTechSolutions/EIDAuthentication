using System;
using System.ComponentModel;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace Ats.BadgeTransfer
{
    internal static class SshBridge
    {
        public static int Main(string[] args)
        {
            // The restricted SSH account has a single forced command. No
            // argument can select another pipe, process, or operation here.
            if (args.Length != 0)
                return 2;
            try
            {
                using (var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(45)))
                    RelayAsync(deadline.Token).GetAwaiter().GetResult();
                return 0;
            }
            catch (UnauthorizedAccessException) { return 3; }
            catch (Win32Exception) { return 4; }
            catch (EndOfStreamException) { return 5; }
            catch (IOException) { return 6; }
            catch (Exception) { return 1; }
        }

        private static async Task RelayAsync(CancellationToken cancel)
        {
            using (var input = Console.OpenStandardInput())
            using (var output = Console.OpenStandardOutput())
            using (cancel.Register(input.Dispose))
            using (cancel.Register(output.Dispose))
            {
                byte[] request = await TransferFrame.ReadAsync(input, cancel).ConfigureAwait(false);
                byte[] response = await EndpointPipeClient.ExchangeWithServiceAsync(request, cancel).ConfigureAwait(false);
                await TransferFrame.WriteAsync(output, response, cancel).ConfigureAwait(false);
            }
        }
    }
}
