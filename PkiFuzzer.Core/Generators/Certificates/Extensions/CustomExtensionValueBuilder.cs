using System.Text.Json;
using Org.BouncyCastle.Asn1;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    public sealed class CustomExtensionValueBuilder : IX509ExtensionValueBuilder
    {
        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            PropertyNameCaseInsensitive = true,
            ReadCommentHandling = JsonCommentHandling.Skip,
            AllowTrailingCommas = true
        };

        public bool CanHandle(CertificateExtensionOptionsBase extension)
        {
            return extension is CustomExtensionOptions;
        }

        public Asn1Encodable Build(CertificateExtensionOptionsBase extension,
                                   X509ExtensionBuildContext context)
        {
            if (extension is not CustomExtensionOptions custom)
            {
                throw new ArgumentException(
                    $"Expected {nameof(CustomExtensionOptions)}.",
                    nameof(extension));
            }

            Validate(custom);

            return custom.ValueMode switch
            {
                CustomExtensionValueMode.RawEncodedValue =>
                    BuildRawEncodedValue(custom),

                CustomExtensionValueMode.Asn1Definition =>
                    BuildAsn1Definition(custom),

                _ => throw new ArgumentOutOfRangeException(
                    nameof(extension),
                    custom.ValueMode,
                    "Unsupported custom extension value mode.")
            };
        }

        private static Asn1Object BuildRawEncodedValue(CustomExtensionOptions custom)
        {
            byte[] encodedValue = custom.RawEncoding switch
            {
                CustomExtensionRawEncoding.Hex =>
                    DecodeHex(custom.RawEncodedValue),

                CustomExtensionRawEncoding.Base64 =>
                    Convert.FromBase64String(custom.RawEncodedValue),

                _ => throw new ArgumentOutOfRangeException(
                    nameof(custom),
                    custom.RawEncoding,
                    "Unsupported raw custom extension encoding.")
            };

            return Asn1Object.FromByteArray(encodedValue);
        }

        private static Asn1Encodable BuildAsn1Definition(CustomExtensionOptions custom)
        {
            CustomAsn1Node node = JsonSerializer.Deserialize<CustomAsn1Node>(
                                      custom.Asn1DefinitionJson,
                                      JsonOptions)
                                  ?? throw new ArgumentException(
                                      "ASN.1 definition JSON cannot be empty.");

            return CustomAsn1DefinitionEncoder.Encode(node);
        }

        private static void Validate(CustomExtensionOptions custom)
        {
            if (string.IsNullOrWhiteSpace(custom.CustomOid))
            {
                throw new ArgumentException("Custom extension OID is required.");
            }

            try
            {
                _ = new DerObjectIdentifier(custom.CustomOid);
            }
            catch (Exception exception)
            {
                throw new ArgumentException(
                    $"Custom extension OID '{custom.CustomOid}' is not valid.",
                    exception);
            }

            if (custom.ValueMode == CustomExtensionValueMode.RawEncodedValue &&
                string.IsNullOrWhiteSpace(custom.RawEncodedValue))
            {
                throw new ArgumentException("Raw encoded extension value is required.");
            }

            if (custom.ValueMode == CustomExtensionValueMode.Asn1Definition &&
                string.IsNullOrWhiteSpace(custom.Asn1DefinitionJson))
            {
                throw new ArgumentException("ASN.1 definition JSON is required.");
            }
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