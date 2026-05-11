using Org.BouncyCastle.X509;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Interfaces.Certificates
{
    public interface IX509ExtensionBuilder
    {
        void AddExtensions(X509V3CertificateGenerator generator,
                           IReadOnlyCollection<CertificateExtensionOptionsBase> extensions,
                           X509ExtensionBuildContext context);
    }
}
