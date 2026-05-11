using System.Globalization;
using System.Text;
using Org.BouncyCastle.Asn1;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    public static class CustomAsn1DefinitionEncoder
    {
        public static Asn1Encodable Encode(CustomAsn1Node node)
        {
            ArgumentNullException.ThrowIfNull(node);

            string type = NormalizeType(node.Type);

            return type switch
            {
                "sequence" => new DerSequence(EncodeChildren(node)),
                "set" => new DerSet(EncodeChildren(node)),

                "objectidentifier" or "oid" =>
                    new DerObjectIdentifier(RequireValue(node, type)),

                "integer" =>
                    new DerInteger(ParseLong(RequireValue(node, type), type)),

                "enumerated" =>
                    new DerEnumerated(ParseInt(RequireValue(node, type), type)),

                "boolean" or "bool" =>
                    DerBoolean.GetInstance(ParseBoolean(RequireValue(node, type), type)),

                "null" =>
                    DerNull.Instance,

                "octetstring" =>
                    new DerOctetString(ParseHexOrUtf8(RequireValue(node, type))),

                "bitstring" =>
                    new DerBitString(ParseHexOrUtf8(RequireValue(node, type))),

                "utf8string" =>
                    new DerUtf8String(RequireValue(node, type)),

                "printablestring" =>
                    new DerPrintableString(RequireValue(node, type)),

                "ia5string" =>
                    new DerIA5String(RequireValue(node, type)),

                "bmpstring" =>
                    new DerBmpString(RequireValue(node, type)),

                "generalizedtime" =>
                    new DerGeneralizedTime(RequireValue(node, type)),

                "utctime" =>
                    new DerUtcTime(RequireValue(node, type)),

                "contextspecific" or "tagged" =>
                    EncodeTagged(node),

                _ => throw new NotSupportedException(
                    $"Unsupported custom ASN.1 node type '{node.Type}'.")
            };
        }

        private static DerTaggedObject EncodeTagged(CustomAsn1Node node)
        {
            if (node.TagNo is null)
            {
                throw new ArgumentException(
                    "ContextSpecific ASN.1 node requires TagNo.",
                    nameof(node));
            }

            if (node.Children.Count != 1)
            {
                throw new ArgumentException(
                    "ContextSpecific ASN.1 node requires exactly one child.",
                    nameof(node));
            }

            Asn1Encodable child = Encode(node.Children[0]);

            return new DerTaggedObject(
                node.Explicit,
                node.TagNo.Value,
                child);
        }

        private static Asn1Encodable[] EncodeChildren(CustomAsn1Node node)
        {
            return [.. node.Children.Select(Encode)];
        }

        private static string RequireValue(CustomAsn1Node node, string type)
        {
            if (string.IsNullOrWhiteSpace(node.Value))
            {
                throw new ArgumentException(
                    $"ASN.1 node type '{type}' requires Value.",
                    nameof(node));
            }

            return node.Value.Trim();
        }

        private static string NormalizeType(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                throw new ArgumentException("ASN.1 node Type is required.");
            }

            return value
                .Trim()
                .Replace("-", string.Empty, StringComparison.Ordinal)
                .Replace("_", string.Empty, StringComparison.Ordinal)
                .ToLowerInvariant();
        }

        private static long ParseLong(string value, string type)
        {
            if (value.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                return Convert.ToInt64(value[2..], 16);
            }

            if (!long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long result))
            {
                throw new ArgumentException(
                    $"ASN.1 node type '{type}' has invalid integer value '{value}'.");
            }

            return result;
        }

        private static int ParseInt(string value, string type)
        {
            long result = ParseLong(value, type);

            if (result < int.MinValue || result > int.MaxValue)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(value),
                    value,
                    $"ASN.1 node type '{type}' requires a 32-bit integer value.");
            }

            return (int)result;
        }

        private static bool ParseBoolean(string value, string type)
        {
            if (bool.TryParse(value, out bool result))
            {
                return result;
            }

            if (value == "1")
            {
                return true;
            }

            if (value == "0")
            {
                return false;
            }

            throw new ArgumentException(
                $"ASN.1 node type '{type}' has invalid boolean value '{value}'.");
        }

        private static byte[] ParseHexOrUtf8(string value)
        {
            string trimmed = value.Trim();

            if (trimmed.StartsWith("hex:", StringComparison.OrdinalIgnoreCase))
            {
                return DecodeHex(trimmed[4..]);
            }

            if (trimmed.StartsWith("utf8:", StringComparison.OrdinalIgnoreCase))
            {
                return Encoding.UTF8.GetBytes(trimmed[5..]);
            }

            return DecodeHex(trimmed);
        }

        private static byte[] DecodeHex(string value)
        {
            string normalized = new(
                [.. value.Where(c => !char.IsWhiteSpace(c) && c != ':' && c != '-')]);

            if (normalized.Length == 0)
            {
                return [];
            }

            if (normalized.Length % 2 != 0)
            {
                throw new ArgumentException("HEX value must contain an even number of hexadecimal characters.");
            }

            byte[] result = new byte[normalized.Length / 2];

            for (int i = 0; i < result.Length; i++)
            {
                string pair = normalized.Substring(i * 2, 2);
                result[i] = Convert.ToByte(pair, 16);
            }

            return result;
        }
    }
}