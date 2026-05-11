using Org.BouncyCastle.Asn1;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    public sealed class FreshestCrlExtensionValueBuilder : IX509ExtensionValueBuilder
    {
        public bool CanHandle(CertificateExtensionOptionsBase extension)
        {
            return extension is FreshestCrlExtensionOptions;
        }

        public Asn1Encodable Build(CertificateExtensionOptionsBase extension,
                                   X509ExtensionBuildContext context)
        {
            if (extension is not FreshestCrlExtensionOptions freshestCrl)
            {
                throw new ArgumentException(
                    $"Expected {nameof(FreshestCrlExtensionOptions)}.",
                    nameof(extension));
            }

            return CrlDistributionPointsExtensionValueBuilder.CreateCrlDistributionPointsValue(freshestCrl);
        }
    }
}