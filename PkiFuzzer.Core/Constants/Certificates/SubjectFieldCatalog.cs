using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Models.Certificates;

namespace PkiFuzzer.Core.Constants.Certificates
{
    public static class SubjectFieldCatalog
    {
        public static IReadOnlyList<SubjectFieldOption> PredefinedFields { get; } = BuildPredefinedFields();

        private static IReadOnlyList<SubjectFieldOption> BuildPredefinedFields()
        {
            List<SubjectFieldOption> fields = [];

            foreach (KeyValuePair<DerObjectIdentifier, string> entry in X509Name.DefaultSymbols)
            {
                if (entry.Key is not DerObjectIdentifier oid ||
                    entry.Value is not string symbol)
                {
                    continue;
                }

                fields.Add(new SubjectFieldOption
                {
                    Code = symbol,
                    DisplayName = BuildDisplayName(symbol, oid),
                    Oid = oid.Id
                });
            }

            return [.. fields.OrderBy(field => field.Code, StringComparer.OrdinalIgnoreCase)];
        }

        private static string BuildDisplayName(string symbol, DerObjectIdentifier oid)
        {
            return $"{symbol} ({oid.Id})";
        }

        public static SubjectFieldOption? GetByCode(string code)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(code);

            return PredefinedFields.FirstOrDefault(field =>
                string.Equals(field.Code, code, StringComparison.OrdinalIgnoreCase));
        }

        public static SubjectFieldOption? GetByOid(string oid)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(oid);

            return PredefinedFields.FirstOrDefault(field =>
                string.Equals(field.Oid, oid, StringComparison.Ordinal));
        }
    }
}
