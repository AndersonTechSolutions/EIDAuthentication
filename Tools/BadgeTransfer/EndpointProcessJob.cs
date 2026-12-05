using Microsoft.Win32.SafeHandles;
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;

namespace Ats.BadgeTransfer
{
    internal sealed class EndpointProcessJob : IDisposable
    {
        private const int BasicAccountingInformation = 1;
        private const int ExtendedLimitInformation = 9;
        private const uint KillOnClose = 0x2000;
        private readonly SafeFileHandle handle;

        internal EndpointProcessJob()
        {
            handle = CreateJobObject(IntPtr.Zero, null);
            try
            {
                if (handle.IsInvalid)
                    throw new Win32Exception();
                var limits = new ExtendedLimits();
                limits.Basic.LimitFlags = KillOnClose;
                if (!SetInformationJobObject(handle, ExtendedLimitInformation, ref limits,
                    (uint)Marshal.SizeOf(typeof(ExtendedLimits))))
                    throw new Win32Exception();
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        }

        internal void Attach(Process process)
        {
            if (!AssignProcessToJobObject(handle, process.Handle))
                throw new Win32Exception();
        }

        internal void Stop()
        {
            var elapsed = Stopwatch.StartNew();
            bool terminated = false;
            while (true)
            {
                BasicAccounting stats;
                uint returned;
                if (!QueryInformationJobObject(handle, BasicAccountingInformation, out stats,
                    (uint)Marshal.SizeOf(typeof(BasicAccounting)), out returned))
                    throw new Win32Exception();
                if (stats.ActiveProcesses == 0)
                    return;
                if (!terminated)
                {
                    if (!TerminateJobObject(handle, 1))
                        throw new Win32Exception();
                    terminated = true;
                }
                if (elapsed.ElapsedMilliseconds >= 2000)
                    throw new IOException("Badge transfer processes require reconciliation.");
                Thread.Sleep(25);
            }
        }

        public void Dispose()
        {
            handle.Dispose();
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BasicLimits
        {
            internal long PerProcessUserTimeLimit, PerJobUserTimeLimit;
            internal uint LimitFlags;
            internal UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize;
            internal uint ActiveProcessLimit;
            internal UIntPtr Affinity;
            internal uint PriorityClass, SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ExtendedLimits
        {
            internal BasicLimits Basic;
            internal ulong ReadOperationCount, WriteOperationCount, OtherOperationCount;
            internal ulong ReadTransferCount, WriteTransferCount, OtherTransferCount;
            internal UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BasicAccounting
        {
            internal long TotalUserTime, TotalKernelTime, PeriodUserTime, PeriodKernelTime;
            internal uint TotalPageFaultCount, TotalProcesses, ActiveProcesses, TotalTerminatedProcesses;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateJobObject(IntPtr attributes, string name);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(SafeFileHandle job, int type, ref ExtendedLimits limits, uint size);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool QueryInformationJobObject(SafeFileHandle job, int type, out BasicAccounting stats,
            uint size, out uint returned);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(SafeFileHandle job, IntPtr process);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateJobObject(SafeFileHandle job, uint exitCode);
    }
}
