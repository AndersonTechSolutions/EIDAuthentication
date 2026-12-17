using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Ats.BadgeTransfer.Tests
{
    public static class EndpointPipeFixture
    {
        private static async Task Refuses<T>(Func<Task> action) where T : Exception
        {
            try
            {
                await action().ConfigureAwait(false);
            }
            catch (T)
            {
                return;
            }
            throw new InvalidOperationException("Expected rejection: " + typeof(T).Name);
        }

        public static async Task Run()
        {
            using (var oversized = new MemoryStream(new byte[] { 0, 16, 0, 0 }))
                await Refuses<InvalidDataException>(() => TransferFrame.ReadAsync(oversized, CancellationToken.None));

            using (var truncated = new MemoryStream(new byte[] { 0, 0, 0, 2, 42 }))
                await Refuses<EndOfStreamException>(() => TransferFrame.ReadAsync(truncated, CancellationToken.None));

            var caller = WindowsIdentity.GetCurrent().User;
            var name = "ats-badge-fixture-" + Guid.NewGuid().ToString("N");
            var sent = Encoding.UTF8.GetBytes("{\"operation\":\"readiness\",\"assignment_id\":42}");
            var reply = Encoding.UTF8.GetBytes("{\"ready\":true}");
            if (EndpointRequest.Parse(sent, "SHIPPINGSTATION", 42).Operation != "readiness")
                throw new InvalidOperationException("Approved source operation did not parse.");
            var invalid = new[]
            {
                "{\"operation\":\"readiness\",\"assignment_id\":42,\"assignment_id\":42}",
                "{\"operation\":\"readiness\",\"assignment_id\":42,\"station\":\"SHIPPINGSTATION\"}",
                "{\"operation\":\"readiness\",\"assignment_id\":42,\"command\":\"hostname\"}",
                "{\"operation\":\"readiness\",\"assignment_id\":\"42\"}",
                "{\"operation\":\"readiness\",\"assignment_id\":42.0}",
                "{\"operation\":\"readiness\",\"assignment_id\":42} {\"extra\":1}",
                "{\"operation\":\"readiness\",\"assignment_id\":42,\"extra\":{\"a\":1}}",
                "{\"__type\":\"unexpected\",\"operation\":\"readiness\",\"assignment_id\":42}",
                "{\"operation\":\"readiness\",\"assignment_id\":43}"
            };
            foreach (var packet in invalid)
                await Refuses<InvalidDataException>(() => Task.FromResult(
                    EndpointRequest.Parse(Encoding.UTF8.GetBytes(packet), "SHIPPINGSTATION", 42)));
            await Refuses<InvalidDataException>(() =>
                Task.FromResult(EndpointRequest.Parse(sent, "WIPESTATION", 42)));
            var import = Encoding.UTF8.GetBytes("{\"operation\":\"import\",\"assignment_id\":42,\"attempt_id\":\""
                + new string('a', 32) + "\",\"envelope\":\"YQ==\"}");
            if (EndpointRequest.Parse(import, "WIPESTATION", 42).Envelope != "YQ==")
                throw new InvalidOperationException("Approved destination operation did not parse.");
            if (EndpointRequest.Parse(import, "MC03-RCVNG-STTN", 42, "MC03-RCVNG-STTN").Envelope != "YQ==")
                throw new InvalidOperationException("Approved MC03 operation did not parse.");
            await Refuses<InvalidDataException>(() =>
                Task.FromResult(EndpointRequest.Parse(import, "WIPESTATION", 42, "MC03-RCVNG-STTN")));
            await Refuses<InvalidDataException>(() =>
                Task.FromResult(EndpointRequest.Parse(import, "RUGGEDPC", 42, "RUGGEDPC")));
            await Refuses<InvalidDataException>(() =>
                Task.FromResult(EndpointRequest.Parse(import, "SHIPPINGSTATION", 42)));
            uint pid = (uint)Process.GetCurrentProcess().Id;
            int calls = 0;
            Func<byte[], CancellationToken, Task<byte[]>> handle = (request, cancel) =>
            {
                EndpointRequest.Parse(request, "SHIPPINGSTATION", 42);
                Interlocked.Increment(ref calls);
                return Task.FromResult(reply);
            };

            using (var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20)))
            using (var server = new EndpointPipeServer(name, caller, handle, TimeSpan.FromSeconds(4)))
            {
                var serving = server.ServeOneAsync(timeout.Token);
                // The restriction holds even when a second pipe has the same owner.
                try
                {
                    using (new EndpointPipeServer(name, caller, handle, TimeSpan.FromSeconds(4)))
                        throw new InvalidOperationException("Second pipe instance was allowed.");
                }
                catch (System.ComponentModel.Win32Exception) { }
                var actual = await EndpointPipeClient.ExchangeAsync(name, () => pid, sent, timeout.Token);
                await serving;
                if (Encoding.UTF8.GetString(actual) != Encoding.UTF8.GetString(reply) || calls != 1)
                    throw new InvalidOperationException("Authorized pipe transfer did not round-trip.");
            }

            using (var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20)))
            using (var server = new EndpointPipeServer(name, caller, handle, TimeSpan.FromSeconds(4)))
            {
                var serving = server.ServeOneAsync(timeout.Token);
                await Refuses<UnauthorizedAccessException>(() =>
                    EndpointPipeClient.ExchangeAsync(name, () => pid + 1, sent, timeout.Token));
                await Refuses<EndOfStreamException>(() => serving);
                if (calls != 1)
                    throw new InvalidOperationException("The client wrote to a pipe with a wrong server PID.");
            }

            using (var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20)))
            // The server principal can connect under the DACL, but the explicit caller
            // check still rejects it when it is not the configured SSH account.
            using (var server = new EndpointPipeServer(name,
                new SecurityIdentifier(WellKnownSidType.LocalServiceSid, null), handle, TimeSpan.FromSeconds(4)))
            {
                var serving = server.ServeOneAsync(timeout.Token);
                await Refuses<IOException>(() => EndpointPipeClient.ExchangeAsync(name, () => pid, sent, timeout.Token));
                await Refuses<UnauthorizedAccessException>(() => serving);
                if (calls != 1)
                    throw new InvalidOperationException("An unapproved caller reached the handler.");
            }

            using (var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20)))
            using (var server = new EndpointPipeServer(name, caller, handle, TimeSpan.FromSeconds(1)))
            {
                var blocking = server.ServeOneAsync(timeout.Token);
                using (var slow = new NamedPipeClientStream(".", name, EndpointPipeServer.ClientAccess,
                    PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None))
                {
                    await slow.ConnectAsync(4000, timeout.Token);
                    await slow.WriteAsync(new byte[] { 0, 0, 0, 8 }, 0, 4, timeout.Token);
                    if (await Task.WhenAny(blocking, Task.Delay(5000)) != blocking)
                        throw new InvalidOperationException("Incomplete pipe request did not time out.");
                    try
                    {
                        await blocking;
                        throw new InvalidOperationException("Incomplete pipe request succeeded.");
                    }
                    catch (IOException) { }
                    catch (OperationCanceledException) { }
                }
                var next = server.ServeOneAsync(timeout.Token);
                await EndpointPipeClient.ExchangeAsync(name, () => pid, sent, timeout.Token);
                await next;
                if (calls != 2)
                    throw new InvalidOperationException("The pipe did not recover after a partial request.");
            }
            Console.WriteLine("Endpoint pipe framing, Windows caller and server identity, and typed station policy verified.");
        }
    }
}
