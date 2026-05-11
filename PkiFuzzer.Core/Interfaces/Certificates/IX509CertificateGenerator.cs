using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;
using PkiFuzzer.Core.Models.Certificates;

namespace PkiFuzzer.Core.Interfaces.Certificates
{
    public interface IX509CertificateGenerator
    {
        X509Certificate GenerateCertificate(CertificateValidityOptions validity);
        X509Certificate GenerateSelfSignedCaCertificate(X509Name issuerSubject, AsymmetricCipherKeyPair issuerKeyPair, string signatureAlgorithm);
    }
}
