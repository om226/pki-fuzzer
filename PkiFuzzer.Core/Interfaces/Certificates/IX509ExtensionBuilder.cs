using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.X509;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Interfaces.Certificates
{
    public interface IX509ExtensionBuilder
    {
        void AddExtensions(X509V3CertificateGenerator generator,
                           IReadOnlyCollection<CertificateExtensionOptionsBase> extensions,
                           X509ExtensionBuildContext context);

        X509Extensions BuildExtensions(IReadOnlyCollection<CertificateExtensionOptionsBase> extensions,
                                       X509ExtensionBuildContext context);
    }
}
