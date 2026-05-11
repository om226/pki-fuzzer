using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Interfaces.Certificates
{
    public interface IX509RawExtensionValueBuilder
    {
        byte[] BuildRaw(CertificateExtensionOptionsBase extension,
                        X509ExtensionBuildContext context);
    }
}