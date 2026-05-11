using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Constants.Certificates;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public class CrlDistributionPointsExtensionOptions : CertificateExtensionOptionsBase
    {
        public override string Oid => X509Extensions.CrlDistributionPoints.Id;

        public override string DisplayName => ExtensionsNames.CrlDistributionPoints;

        public List<CrlDistributionPointEntry> DistributionPoints { get; set; } = [];

        public bool AllowEmptyFullName { get; set; }

        public bool AllowEmptyRelativeNameValue { get; set; }

        public bool AllowDistributionPointWithoutName { get; set; }
    }
}
