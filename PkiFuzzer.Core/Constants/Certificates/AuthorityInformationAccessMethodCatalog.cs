using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Constants.Certificates
{
    public static class AuthorityInformationAccessMethodCatalog
    {
        public static AuthorityInformationAccessMethodCatalogItem Ocsp { get; } = new()
        {
            Code = "ocsp",
            DisplayName = "OCSP",
            Oid = X509ObjectIdentifiers.IdADOcsp.Id,
            Group = "PKIX"
        };

        public static AuthorityInformationAccessMethodCatalogItem CaIssuers { get; } = new()
        {
            Code = "caIssuers",
            DisplayName = "CA Issuers",
            Oid = X509ObjectIdentifiers.IdADCAIssuers.Id,
            Group = "PKIX"
        };

        public static IReadOnlyList<AuthorityInformationAccessMethodCatalogItem> StandardMethods { get; } =
        [
            Ocsp,
            CaIssuers
        ];

        public static AuthorityInformationAccessMethodCatalogItem CreateCustom(string oid)
        {
            return new AuthorityInformationAccessMethodCatalogItem
            {
                Code = oid,
                DisplayName = $"Custom access method: {oid}",
                Oid = oid,
                Group = "Custom",
                IsCustom = true
            };
        }
    }
}