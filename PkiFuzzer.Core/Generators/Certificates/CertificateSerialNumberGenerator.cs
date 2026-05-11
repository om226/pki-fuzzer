using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Utils;

namespace PkiFuzzer.Core.Generators.Certificates
{
    public static class CertificateSerialNumberGenerator
    {
        private static readonly SecureRandom SecureRandom = new();

        public static BigInteger Generate(CertificateSerialNumberOptions options)
        {
            ArgumentNullException.ThrowIfNull(options);

            return options.Mode switch
            {
                CertificateSerialNumberMode.Random =>
                    GenerateRandom(lengthBytes: 16, allowHighBitSet: false),

                CertificateSerialNumberMode.RandomWithLength =>
                    GenerateRandom(
                        options.RandomLengthBytes,
                        options.AllowHighBitSet),

                CertificateSerialNumberMode.CustomHex =>
                    CreateFromHex(options.CustomHexValue),

                CertificateSerialNumberMode.CustomDecimal =>
                    CreateFromDecimal(options.CustomDecimalValue),

                _ => throw new NotSupportedException(
                    $"Unsupported serial number mode '{options.Mode}'.")
            };
        }

        private static BigInteger GenerateRandom(int lengthBytes,
                                                 bool allowHighBitSet)
        {
            if (lengthBytes <= 0)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(lengthBytes),
                    lengthBytes,
                    "Serial number length must be greater than zero.");
            }

            byte[] bytes = new byte[lengthBytes];

            do
            {
                SecureRandom.NextBytes(bytes);

                if (!allowHighBitSet)
                {
                    bytes[0] &= 0x7F;
                }
            }
            while (bytes.All(b => b == 0));

            return new BigInteger(1, bytes);
        }

        private static BigInteger CreateFromHex(string? value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                throw new ArgumentException(
                    "Custom HEX serial number is required.",
                    nameof(value));
            }

            byte[] bytes = Asn1Utils.ParseHexBytes(value);

            BigInteger serial = new(1, bytes);

            ValidateSerial(serial);

            return serial;
        }

        private static BigInteger CreateFromDecimal(string? value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                throw new ArgumentException(
                    "Custom decimal serial number is required.",
                    nameof(value));
            }

            BigInteger serial;

            try
            {
                serial = new BigInteger(value.Trim(), 10);
            }
            catch (Exception ex)
            {
                throw new ArgumentException(
                    $"Invalid decimal serial number '{value}'.",
                    nameof(value),
                    ex);
            }

            ValidateSerial(serial);

            return serial;
        }

        private static void ValidateSerial(BigInteger serial)
        {
            if (serial.SignValue <= 0)
            {
                throw new ArgumentException(
                    "Serial number cannot be negative.");
            }
        }
    }
}