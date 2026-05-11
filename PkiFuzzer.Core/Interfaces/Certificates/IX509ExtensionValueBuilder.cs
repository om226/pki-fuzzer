using Org.BouncyCastle.Asn1;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Interfaces.Certificates
{
    public interface IX509ExtensionValueBuilder
    {
        bool CanHandle(CertificateExtensionOptionsBase extension);

        Asn1Encodable Build(CertificateExtensionOptionsBase extension, X509ExtensionBuildContext context);
    }
}
