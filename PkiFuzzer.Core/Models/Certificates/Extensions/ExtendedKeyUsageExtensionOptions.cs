using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Constants.Certificates;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class ExtendedKeyUsageExtensionOptions : CertificateExtensionOptionsBase
    {
        public override string Oid => X509Extensions.ExtendedKeyUsage.Id;

        public override string DisplayName => ExtensionsNames.ExtendedKeyUsage;

        public List<ExtendedKeyUsageEntry> Usages { get; set; } = [];

        public bool IncludeExtendedUsages { get; set; }

        public bool IncludeDeprecatedUsages { get; set; }

        public bool IncludeVendorSpecificUsages { get; set; }
    }
}
