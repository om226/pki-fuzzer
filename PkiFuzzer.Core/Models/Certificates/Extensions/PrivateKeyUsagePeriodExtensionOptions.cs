using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Constants.Certificates;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class PrivateKeyUsagePeriodExtensionOptions : CertificateExtensionOptionsBase
    {
        public override string Oid => X509Extensions.PrivateKeyUsagePeriod.Id;

        public override string DisplayName => ExtensionsNames.PrivateKeyUsagePeriod;

        public bool IncludeNotBefore { get; set; } = true;

        public DateTime NotBefore { get; set; } = DateTime.UtcNow;

        public bool IncludeNotAfter { get; set; } = true;

        public DateTime NotAfter { get; set; } = DateTime.UtcNow.AddYears(1);

        public bool AllowEmptyExtension { get; set; }

        public bool AllowNotAfterBeforeNotBefore { get; set; }

        public bool EncodeDatesAsUtcTimeForMalformedTesting { get; set; }

        public bool UseExplicitTaggingForMalformedTesting { get; set; }

        public bool SwapTagNumbersForMalformedTesting { get; set; }
    }
}