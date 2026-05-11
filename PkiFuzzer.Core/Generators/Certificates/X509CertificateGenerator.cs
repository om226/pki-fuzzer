using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Generators.Certificates
{
    public class X509CertificateGenerator : IX509CertificateGenerator
    {
        private readonly SecureRandom secureRandom = new();

        public X509Name? Subject { get; internal set; }
        public AsymmetricKeyParameter? PublicKey { get; internal set; }
        public string? SignatureAlgorithm { get; internal set; }
        public X509Name? IssuerDN { get; internal set; }
        public AsymmetricCipherKeyPair? IssuerKeyPair { get; internal set; }

        public CertificateExtensionsOptions? CertificateExtensionsOptions { get; internal set; }
        public IX509ExtensionBuilder? ExtensionBuilder { get; internal set; }
        public X509Certificate? IssuerCertificate { get; internal set; }
        public required BigInteger SerialNumber { get; set; }

        public X509Certificate GenerateCertificate(CertificateValidityOptions validity)
        {
            X509V3CertificateGenerator cGenerator = new();

            cGenerator.SetSerialNumber(SerialNumber);
            cGenerator.SetIssuerDN(IssuerDN);
            cGenerator.SetSubjectDN(Subject);
            cGenerator.SetNotBefore(validity.StartDate);
            cGenerator.SetNotAfter(validity.EndDate);
            cGenerator.SetPublicKey(PublicKey);

            SetExtensions(cGenerator, validity);

            Asn1SignatureFactory signatureFactory =
                new(SignatureAlgorithm, IssuerKeyPair?.Private, secureRandom);

            return cGenerator.Generate(signatureFactory);
        }

        private void SetExtensions(X509V3CertificateGenerator cGenerator, CertificateValidityOptions validity)
        {
            if (CertificateExtensionsOptions == null)
            {
                return;
            }

            X509ExtensionBuildContext extensionBuildContext = new()
            {
                SubjectPublicKey = PublicKey!,
                IssuerPublicKey = IssuerKeyPair?.Public,
                IssuerCertificate = IssuerCertificate,
                IssuerName = IssuerDN,
                IssuerSerialNumber = IssuerCertificate?.SerialNumber,
                CertificateSerialNumber = SerialNumber,
                SubjectName = Subject,
                NotBefore = validity.StartDate,
                NotAfter = validity.EndDate
            };

            ExtensionBuilder?.AddExtensions(cGenerator, CertificateExtensionsOptions.Extensions, extensionBuildContext);
        }

        public X509Certificate GenerateSelfSignedCaCertificate(X509Name issuerSubject,
                                                               AsymmetricCipherKeyPair issuerKeyPair,
                                                               string signatureAlgorithm)
        {
            Subject = issuerSubject;
            IssuerDN = issuerSubject;
            IssuerKeyPair = issuerKeyPair;
            PublicKey = issuerKeyPair.Public;
            SignatureAlgorithm = signatureAlgorithm;

            SerialNumber = CertificateSerialNumberGenerator.Generate(new() { Mode = CertificateSerialNumberMode.Random });

            BasicConstraintsExtensionOptions basicConstraintsExtensionOptions = new()
            {
                Critical = true,
                IsCertificateAuthority = true,
                IncludePathLengthConstraint = false,
                PathLengthConstraint = 0
            };

            KeyUsageExtensionOptions keyUsageOptions = new()
            {
                Critical = true,
                KeyCertSign = true,
                CrlSign = true
            };

            CertificateExtensionsOptions = new CertificateExtensionsOptions
            {
                Extensions = [basicConstraintsExtensionOptions, keyUsageOptions]
            };

            CertificateValidityOptions validity = new()
            {
                StartDate = DateTime.UtcNow.AddYears(-1),
                EndDate = DateTime.UtcNow.AddYears(8)
            };

            return GenerateCertificate(validity);
        }
    }
}