using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Constants.Certificates;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class FreshestCrlExtensionOptions : CrlDistributionPointsExtensionOptions
    {
        public override string Oid => X509Extensions.FreshestCrl.Id;

        public override string DisplayName => ExtensionsNames.FreshestCrl;
    }
}