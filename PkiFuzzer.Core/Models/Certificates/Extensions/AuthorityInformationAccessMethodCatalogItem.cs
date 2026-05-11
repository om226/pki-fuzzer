namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class AuthorityInformationAccessMethodCatalogItem
    {
        public string Code { get; init; } = string.Empty;

        public string DisplayName { get; init; } = string.Empty;

        public string Oid { get; init; } = string.Empty;

        public string Group { get; init; } = string.Empty;

        public bool IsCustom { get; init; }
    }
}
