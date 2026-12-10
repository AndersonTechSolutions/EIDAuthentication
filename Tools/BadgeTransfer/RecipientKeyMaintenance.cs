using Microsoft.Win32;
using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace Ats.BadgeTransfer
{
    internal static class RecipientKeyMaintenance
    {
        private const string KeyPrefix = "ATS.EID.Transfer.Recipient.V1.";
        private const int OfferLifetimeSeconds = 300;

        internal static void SweepMachine()
        {
            using (var records = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\ATS\BadgeTransfer\Recipient", true))
            {
                if (records == null)
                    throw new InvalidOperationException("The protected recipient registry is missing.");
                Sweep(records, CngKeyOpenOptions.MachineKey, DateTimeOffset.UtcNow);
            }
        }

        internal static void Sweep(RegistryKey records, CngKeyOpenOptions options, DateTimeOffset now)
        {
            var provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;
            foreach (string id in records.GetSubKeyNames())
            {
                if (!Regex.IsMatch(id, @"\A[0-9a-f]{32}\z", RegexOptions.CultureInvariant))
                    throw new InvalidOperationException("Unexpected recipient registry entry.");
                DateTimeOffset created;
                using (var record = records.OpenSubKey(id))
                {
                    string timestamp = record == null ? null : record.GetValue("CreatedUtc") as string;
                    if (DateTimeOffset.TryParseExact(timestamp, "o", CultureInfo.InvariantCulture,
                        DateTimeStyles.AssumeUniversal, out created)
                        && created <= now && (now - created).TotalSeconds < OfferLifetimeSeconds)
                        continue;
                }
                string name = KeyPrefix + id;
                if (CngKey.Exists(name, provider, options))
                    using (var key = CngKey.Open(name, provider, options))
                        key.Delete();
                records.DeleteSubKey(id, false);
            }
        }
    }
}
