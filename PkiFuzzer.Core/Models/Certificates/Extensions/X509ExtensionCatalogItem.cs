namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class X509ExtensionCatalogItem
    {
        public required string Code { get; init; }

        public required string Oid { get; init; }

        public required string DisplayName { get; init; }

        public required string Group { get; init; }

        public required string Description { get; init; }
    }
}
