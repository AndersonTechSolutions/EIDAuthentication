using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

namespace Ats.BadgeTransfer
{
    // Validate the v0.4.1 EIDCARD1 format before using the native installer.
    // Only the certificate is decoded as X.509. The PIN is never made a string.
    public static class EnrollmentCopy
    {
        public const int MaxLength = 65536;
        private const int CredentialHeader = 36; // FIELD_OFFSET(EID_PRIVATE_DATA, Data)
        private static readonly UTF8Encoding StrictUtf8 = new UTF8Encoding(false, true);

        public static void Validate(byte[] copy, string approvedSourceAccount, byte[] approvedCertificateSha256)
        {
            if (copy == null || copy.Length == 0 || copy.Length > MaxLength ||
                !IsSupportedAccount(approvedSourceAccount) ||
                approvedCertificateSha256 == null || approvedCertificateSha256.Length != 32)
                throw new InvalidDataException("Invalid enrollment copy or approval.");

            int offset = 0;
            var header = NextLine(copy, ref offset);
            if (ReadField(copy, header, "EIDCARD1").Count != 0)
                throw new InvalidDataException("Unexpected enrollment header.");
            var account = ReadField(copy, NextLine(copy, ref offset), "account=");
            string accountName = Encoding.ASCII.GetString(copy, account.Offset, account.Count);
            if (!IsSupportedAccount(accountName) ||
                !String.Equals(approvedSourceAccount, accountName, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Enrollment account does not match its approval.");
            var credential = ReadField(copy, NextLine(copy, ref offset), "credential=");
            var pin = ReadField(copy, NextLine(copy, ref offset), "pin=");
            if (offset != copy.Length || pin.Count == 0 || pin.Count > 256)
                throw new InvalidDataException("Invalid or missing saved PIN field.");
            try
            {
                if (StrictUtf8.GetCharCount(copy, pin.Offset, pin.Count) > 64)
                    throw new InvalidDataException("Invalid saved PIN length.");
            }
            catch (DecoderFallbackException)
            {
                throw new InvalidDataException("Invalid saved PIN encoding.");
            }

            string encoded = Encoding.ASCII.GetString(copy, credential.Offset, credential.Count);
            byte[] blob;
            try { blob = Convert.FromBase64String(encoded); }
            catch (FormatException) { throw new InvalidDataException("Invalid enrollment credential encoding."); }
            try
            {
                if (!String.Equals(encoded, Convert.ToBase64String(blob), StringComparison.Ordinal))
                    throw new InvalidDataException("Noncanonical enrollment credential encoding.");
                ValidateCredential(blob, approvedCertificateSha256);
            }
            finally { Array.Clear(blob, 0, blob.Length); }
        }

        internal static bool IsSupportedAccount(string name)
        {
            return name != null && Regex.IsMatch(name, @"\A[A-Za-z0-9][A-Za-z0-9._-]{0,19}\z");
        }

        private static void ValidateCredential(byte[] blob, byte[] approvedSha256)
        {
            if (blob.Length <= CredentialHeader || blob.Length > 65535 || BitConverter.ToUInt32(blob, 0) != 2)
                throw new InvalidDataException("The enrollment credential is not in the encrypted format.");
            int certOffset = BitConverter.ToUInt16(blob, 4);
            int certLength = BitConverter.ToUInt16(blob, 6);
            int keyOffset = BitConverter.ToUInt16(blob, 8);
            int keyLength = BitConverter.ToUInt16(blob, 10);
            int passwordOffset = BitConverter.ToUInt16(blob, 12);
            int passwordLength = BitConverter.ToUInt16(blob, 14);
            int used = CredentialHeader + passwordOffset + passwordLength;
            // ExportCredential may include the native struct's four Data bytes.
            if (certOffset != 0 || certLength == 0 || keyLength == 0 || passwordLength == 0 ||
                keyOffset != certLength || passwordOffset != keyOffset + keyLength ||
                (blob.Length != used && blob.Length != used + 4))
                throw new InvalidDataException("Invalid enrollment credential layout.");

            using (var sha256 = SHA256.Create())
            {
                if (!Equal(sha256.ComputeHash(blob, CredentialHeader, certLength), approvedSha256, 0))
                    throw new InvalidDataException("Enrollment certificate does not match its approval.");
            }
            using (var sha1 = SHA1.Create())
            {
                if (!Equal(sha1.ComputeHash(blob, CredentialHeader, certLength), blob, 16))
                    throw new InvalidDataException("Enrollment certificate thumbprint does not match the stored credential.");
            }
            var der = new byte[certLength];
            Buffer.BlockCopy(blob, CredentialHeader, der, 0, certLength);
            if (X509Certificate2.GetCertContentType(der) != X509ContentType.Cert)
                throw new InvalidDataException("Enrollment certificate encoding is invalid.");
        }

        private static bool Equal(byte[] expected, byte[] actual, int offset)
        {
            if (actual.Length - offset < expected.Length)
                return false;
            int difference = 0;
            for (int i = 0; i < expected.Length; i++)
                difference |= expected[i] ^ actual[offset + i];
            return difference == 0;
        }

        private static ArraySegment<byte> NextLine(byte[] copy, ref int offset)
        {
            int start = offset;
            while (offset < copy.Length && copy[offset] != 13)
            {
                if (copy[offset] == 0 || copy[offset] == 10)
                    throw new InvalidDataException("Unexpected enrollment line break or null byte.");
                offset++;
            }
            if (offset + 1 >= copy.Length || copy[offset + 1] != 10)
                throw new InvalidDataException("Truncated enrollment file.");
            var line = new ArraySegment<byte>(copy, start, offset - start);
            offset += 2;
            return line;
        }

        private static ArraySegment<byte> ReadField(byte[] copy, ArraySegment<byte> line, string prefix)
        {
            if (line.Count < prefix.Length || !Equal(Encoding.ASCII.GetBytes(prefix), copy, line.Offset))
                throw new InvalidDataException("Unexpected enrollment field.");
            return new ArraySegment<byte>(copy, line.Offset + prefix.Length, line.Count - prefix.Length);
        }
    }
}
