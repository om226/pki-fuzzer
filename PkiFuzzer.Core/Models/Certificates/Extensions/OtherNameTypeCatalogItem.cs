namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class OtherNameTypeCatalogItem
    {
        public required string Code { get; init; }

        public required string Oid { get; init; }

        public required string DisplayName { get; init; }

        public string? Description { get; init; }

        public bool IsMicrosoftSpecific { get; init; }

        public bool IsPkixStandard { get; init; }

        public bool IsDeprecated { get; init; }

        public bool IsCustom { get; init; }
    }
}
