using Org.BouncyCastle.Asn1;

namespace PkiFuzzer.Core.Utils
{
    public static class ObjectIdentifierUtils
    {
        public static bool IsValidOid(string? value)
        {
            return TryCreate(value, out _);
        }

        public static bool TryCreate(
            string? value,
            out DerObjectIdentifier? objectIdentifier)
        {
            objectIdentifier = null;

            if (string.IsNullOrWhiteSpace(value))
            {
                return false;
            }

            try
            {
                objectIdentifier = new DerObjectIdentifier(value.Trim());
                return true;
            }
            catch
            {
                return false;
            }
        }

        public static DerObjectIdentifier? Create(string value)
        {
            if (TryCreate(value, out DerObjectIdentifier? objectIdentifier))
            {
                return objectIdentifier;
            }

            throw new ArgumentException(
                $"Invalid object identifier '{value}'.",
                nameof(value));
        }

        public static string Normalize(string value)
        {
            return Create(value)?.Id ?? string.Empty;
        }
    }
}
