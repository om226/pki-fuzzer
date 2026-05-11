using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pkcs;
using PkiFuzzer.Core.Models.KeyTypes;

namespace PkiFuzzer.Core.Interfaces.Csr
{
    public interface IPkcs10Generator
    {
        Pkcs10CertificationRequest CreatePkcs10CertificationRequest(AsymmetricCipherKeyPair keyPair);
        IPkcs10Generator SupportsCsrGeneration(KeyTypeBase keyType);
        IPkcs10Generator UseSubject(X509Name? subject);
        IPkcs10Generator WithSignatureAlgorithm(string signatureAlgorithm);
    }
}
