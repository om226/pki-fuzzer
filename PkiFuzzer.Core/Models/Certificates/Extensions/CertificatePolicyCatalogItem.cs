namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class CertificatePolicyCatalogItem
    {
        public string Code { get; init; } = string.Empty;

        public string DisplayName { get; init; } = string.Empty;

        public string Oid { get; init; } = string.Empty;

        public string Group { get; init; } = string.Empty;
    }
}
