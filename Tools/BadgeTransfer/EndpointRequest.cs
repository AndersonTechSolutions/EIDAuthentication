using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.Serialization.Json;
using System.Text.RegularExpressions;
using System.Xml;

namespace Ats.BadgeTransfer
{
    // Keep the privileged endpoint binding independent of the broker's routing.
    // The service supplies the local station and approved assignment.
    public sealed class EndpointRequest
    {
        public string Operation { get; private set; }
        public long AssignmentId { get; private set; }
        public string AttemptId { get; private set; }
        public string Nonce { get; private set; }
        public string Offer { get; private set; }
        public string Envelope { get; private set; }

        private EndpointRequest() { }

        public const string SourceStation = "SHIPPINGSTATION";
        public const string DefaultTargetStation = "WIPESTATION";

        public static bool IsSupportedTarget(string target)
        {
            return target == DefaultTargetStation || target == "MC03-RCVNG-STTN";
        }

        public static EndpointRequest Parse(byte[] frame, string station, long approvedAssignmentId)
        {
            return Parse(frame, station, approvedAssignmentId, DefaultTargetStation);
        }

        public static EndpointRequest Parse(byte[] frame, string station, long approvedAssignmentId, string approvedTarget)
        {
            if (frame == null || frame.Length == 0 || frame.Length > TransferFrame.MaxLength)
                throw new InvalidDataException("Invalid badge request length.");
            if (!IsSupportedTarget(approvedTarget) || (station != SourceStation && station != approvedTarget))
                throw new InvalidDataException("Station has no approved badge route.");

            var fields = ReadFields(frame);
            string action = Take(fields, "operation", "string");
            string assignment = Take(fields, "assignment_id", "number");
            long assignmentId;
            if (!Regex.IsMatch(assignment, @"\A[1-9][0-9]{0,9}\z") ||
                !long.TryParse(assignment, NumberStyles.None, CultureInfo.InvariantCulture, out assignmentId) ||
                assignmentId != approvedAssignmentId)
                throw new InvalidDataException("Badge assignment is not approved on this station.");

            var request = new EndpointRequest { Operation = action, AssignmentId = assignmentId };
            switch (action)
            {
                case "readiness":
                case "begin":
                case "seal":
                    if (station != SourceStation)
                        throw new InvalidDataException("Badge operation denied for this station.");
                    break;
                case "issue_offer":
                case "import":
                case "receipt":
                    if (station != approvedTarget)
                        throw new InvalidDataException("Badge operation denied for this station.");
                    break;
                default:
                    throw new InvalidDataException("Unknown badge operation.");
            }
            if (action != "readiness")
            {
                request.AttemptId = Take(fields, "attempt_id", "string");
                if (!Regex.IsMatch(request.AttemptId, @"\A[0-9a-f]{32}\z"))
                    throw new InvalidDataException("Invalid badge transfer attempt.");
            }
            if (action == "issue_offer")
            {
                request.Nonce = Take(fields, "nonce", "string");
                if (!Regex.IsMatch(request.Nonce, @"\A[0-9a-f]{64}\z"))
                    throw new InvalidDataException("Invalid badge transfer nonce.");
            }
            if (action == "seal")
                request.Offer = TakeBase64(fields, "offer", 8192);
            if (action == "import")
                request.Envelope = TakeBase64(fields, "envelope", 400000);
            if (fields.Count != 0)
                throw new InvalidDataException("Unexpected badge request field.");
            return request;
        }

        private static Dictionary<string, Tuple<string, string>> ReadFields(byte[] frame)
        {
            var quotas = new XmlDictionaryReaderQuotas
            {
                MaxDepth = 3, MaxStringContentLength = TransferFrame.MaxLength,
                MaxNameTableCharCount = 2048, MaxBytesPerRead = 4096
            };
            var fields = new Dictionary<string, Tuple<string, string>>(StringComparer.Ordinal);
            try
            {
                using (var reader = JsonReaderWriterFactory.CreateJsonReader(frame, quotas))
                {
                    if (reader.MoveToContent() != XmlNodeType.Element || reader.AttributeCount != 1 ||
                        reader.GetAttribute("type") != "object")
                        throw new InvalidDataException("Badge request must be an object.");
                    reader.ReadStartElement();
                    while (reader.MoveToContent() == XmlNodeType.Element)
                    {
                        string name = reader.LocalName;
                        string type = reader.GetAttribute("type");
                        if (reader.NamespaceURI.Length != 0 || reader.AttributeCount != 1 ||
                            (type != "string" && type != "number") ||
                            fields.Count >= 4 || fields.ContainsKey(name))
                            throw new InvalidDataException("Unexpected badge request structure.");
                        fields.Add(name, Tuple.Create(type, reader.ReadElementContentAsString()));
                    }
                    reader.ReadEndElement();
                    if (reader.MoveToContent() != XmlNodeType.None)
                        throw new InvalidDataException("Unexpected trailing badge request.");
                }
            }
            catch (XmlException)
            {
                throw new InvalidDataException("Malformed badge request.");
            }
            return fields;
        }

        private static string Take(Dictionary<string, Tuple<string, string>> fields, string name, string type)
        {
            Tuple<string, string> field;
            if (!fields.TryGetValue(name, out field) || field.Item1 != type)
                throw new InvalidDataException("Missing or invalid badge request field.");
            fields.Remove(name);
            return field.Item2;
        }

        private static string TakeBase64(Dictionary<string, Tuple<string, string>> fields, string name, int limit)
        {
            string text = Take(fields, name, "string");
            if (text.Length < 4 || text.Length > limit)
                throw new InvalidDataException("Invalid badge transfer blob length.");
            byte[] raw;
            try { raw = Convert.FromBase64String(text); }
            catch (FormatException) { throw new InvalidDataException("Invalid badge transfer blob."); }
            if (Convert.ToBase64String(raw) != text)
                throw new InvalidDataException("Noncanonical badge transfer blob.");
            return text;
        }
    }
}
