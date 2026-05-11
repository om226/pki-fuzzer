using System;
using System.Collections.Generic;
using System.Text;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class ExtendedKeyUsageEntry
    {
        public required string Oid { get; set; }

        public required string DisplayName { get; set; }

        public bool IsCustom { get; set; }

        public bool IsDeprecated { get; set; }

        public ExtendedKeyUsageCategory Category { get; set; }

        public static ExtendedKeyUsageEntry FromCatalogItem(
            ExtendedKeyUsageCatalogItem item)
        {
            ArgumentNullException.ThrowIfNull(item);

            return new ExtendedKeyUsageEntry
            {
                Oid = item.Oid,
                DisplayName = item.DisplayName,
                IsCustom = item.IsCustom,
                IsDeprecated = item.IsDeprecated,
                Category = item.Category
            };
        }

        public static ExtendedKeyUsageEntry FromCustomOid(string oid)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(oid);

            string normalizedOid = oid.Trim();

            return new ExtendedKeyUsageEntry
            {
                Oid = normalizedOid,
                DisplayName = $"Custom OID: {normalizedOid}",
                IsCustom = true,
                IsDeprecated = false,
                Category = ExtendedKeyUsageCategory.Custom
            };
        }
    }
}
