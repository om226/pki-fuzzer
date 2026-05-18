using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Generators.Certificates
{
    public class X509CertificateGeneratorBuilder(IX509ExtensionBuilder extensionBuilder) : IX509CertificateGeneratorBuilder
    {
        private X509Name? _subject;
        private AsymmetricKeyParameter? _publicKey;
        private string? _signatureAlgorithm;
        private X509Name? _issuerDn;
        private AsymmetricCipherKeyPair? _issuerKeyPair;
        private CertificateExtensionsOptions? _extensions;
        private X509Certificate? _issuerCertificate;
        private BigInteger? _serialNumber;

        public IX509CertificateGenerator Build()
        {
            return new X509CertificateGenerator()
            {
                Subject = _subject,
                IssuerKeyPair = _issuerKeyPair,
                PublicKey = _publicKey,
                SignatureAlgorithm = _signatureAlgorithm,
                IssuerDN = _issuerDn,
                CertificateExtensionsOptions = _extensions,
                SerialNumber = _serialNumber ?? throw new InvalidOperationException("Serial number must be set."),

                ExtensionBuilder = extensionBuilder,
                IssuerCertificate = _issuerCertificate
            };
        }

        public IX509CertificateGeneratorBuilder UseIssuerCertificate(X509Certificate? issuerCertificate)
        {
            _issuerCertificate = issuerCertificate;

            return this;
        }

        public IX509CertificateGeneratorBuilder UseIssuerKeyPair(AsymmetricCipherKeyPair keyPair)
        {
            _issuerKeyPair = keyPair;

            return this;
        }

        public IX509CertificateGeneratorBuilder UsePublicKey(AsymmetricKeyParameter publicKey)
        {
            _publicKey = publicKey;

            return this;
        }

        public IX509CertificateGeneratorBuilder UseSerialNumber(CertificateSerialNumberOptions serialNumberOptions)
        {
            _serialNumber = CertificateSerialNumberGenerator.Generate(serialNumberOptions);

            return this;
        }

        public IX509CertificateGeneratorBuilder UseSerialNumber(BigInteger serialNumber)
        {
            ArgumentNullException.ThrowIfNull(serialNumber);

            _serialNumber = serialNumber;

            return this;
        }

        public IX509CertificateGeneratorBuilder UseSubject(X509Name subject)
        {
            _subject = subject;

            return this;
        }

        public IX509CertificateGeneratorBuilder WithExtensions(CertificateExtensionsOptions extensions)
        {
            _extensions = extensions;

            return this;
        }

        public IX509CertificateGeneratorBuilder WithIssuerDN(X509Name subject)
        {
            _issuerDn = subject;

            return this;
        }

        public IX509CertificateGeneratorBuilder WithSignatureAlgorithm(string signatureAlgorithm)
        {
            _signatureAlgorithm = signatureAlgorithm;

            return this;
        }
    }
}
