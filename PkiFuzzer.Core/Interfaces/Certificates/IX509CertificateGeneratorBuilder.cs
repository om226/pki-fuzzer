using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Interfaces.Certificates
{
    public interface IX509CertificateGeneratorBuilder
    {
        IX509CertificateGenerator Build();
        IX509CertificateGeneratorBuilder UseIssuerCertificate(X509Certificate? issuerCertificate);
        IX509CertificateGeneratorBuilder UseIssuerKeyPair(AsymmetricCipherKeyPair keyPair);
        IX509CertificateGeneratorBuilder UsePublicKey(AsymmetricKeyParameter publicKey);
        IX509CertificateGeneratorBuilder UseSerialNumber(CertificateSerialNumberOptions serialNumberOptions);
        IX509CertificateGeneratorBuilder UseSerialNumber(BigInteger serialNumber);
        IX509CertificateGeneratorBuilder UseSubject(X509Name subject);
        IX509CertificateGeneratorBuilder WithExtensions(CertificateExtensionsOptions extensions);
        IX509CertificateGeneratorBuilder WithIssuerDN(X509Name subject);
        IX509CertificateGeneratorBuilder WithSignatureAlgorithm(string signatureAlgorithm);
    }
}
