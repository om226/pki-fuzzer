namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class ExtendedKeyUsageCatalogItem
    {
        public required string Code { get; init; }

        public required string Oid { get; init; }

        public required string DisplayName { get; init; }

        public string? Description { get; init; }

        public ExtendedKeyUsageCategory Category { get; init; } = ExtendedKeyUsageCategory.Common;

        public bool IsDeprecated { get; init; }

        public bool IsCustom { get; init; }
    }
}
