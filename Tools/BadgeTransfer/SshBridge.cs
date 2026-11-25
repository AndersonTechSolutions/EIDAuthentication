using System;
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
            catch (Exception)
            {
                Console.Error.WriteLine("Badge transfer endpoint unavailable or refused.");
                return 1;
            }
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
