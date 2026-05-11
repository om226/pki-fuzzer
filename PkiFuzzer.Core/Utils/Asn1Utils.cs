using System.Text;
using Org.BouncyCastle.Asn1;

namespace PkiFuzzer.Core.Utils
{
    public static class Asn1Utils
    {
        public static Asn1Object ParseDerHex(string hex)
        {
            try
            {
                byte[] der = ParseHexBytes(hex);

                return Asn1Object.FromByteArray(der);
            }
            catch (Exception ex)
            {
                throw new ArgumentException(
                    "Invalid DER HEX value.",
                    nameof(hex),
                    ex);
            }
        }

        public static byte[] ParseHexBytes(string hex)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(hex);

            try
            {
                return Convert.FromHexString(RemoveHexSeparators(hex));
            }
            catch (Exception ex)
            {
                throw new ArgumentException(
                    "Invalid HEX value.",
                    nameof(hex),
                    ex);
            }
        }

        public static string RemoveHexSeparators(string hex)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(hex);

            StringBuilder builder = new(hex.Length);

            foreach (var c in from char c in hex
                              where !char.IsWhiteSpace(c) &&
                                c != ':' &&
                                c != '-' &&
                                c != ','
                              select c)
            {
                builder.Append(c);
            }

            return builder.ToString();
        }
    }
}