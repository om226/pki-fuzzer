using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;
using PkiFuzzer.Core.Constants.Issuers;
using PkiFuzzer.Core.Interfaces;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Interfaces.KeyGeneration;
using PkiFuzzer.Core.Models.Issuers;
using PkiFuzzer.Core.Models.KeyGeneration;

namespace PkiFuzzer.Core.Generators.Issuers
{
    public class DummyIssuerGenerator(IRsaKeyMaterialGenerator rsaKeyMaterialGenerator,
                                      IX509CertificateGenerator x509CertificateGenerator) : IDummyIssuerGenerator
    {
        public IssuerMaterial GenerateDummyIssuer(string signatureAlgorithm)
        {
            RsaKeyGenSpec issuerKeySpec = new()
            {
                KeySize = DummyIssuerConstants.KeySize
            };

            AsymmetricCipherKeyPair issuerKeyPair =
                rsaKeyMaterialGenerator.Generate(issuerKeySpec);

            X509Name issuerSubject = new(DummyIssuerConstants.DistinguishedName);

            X509Certificate issuerCertificate =
                x509CertificateGenerator.GenerateSelfSignedCaCertificate(
                    issuerSubject,
                    issuerKeyPair,
                    signatureAlgorithm);

            return new IssuerMaterial
            {
                Certificate = issuerCertificate,
                KeyPair = issuerKeyPair
            };
        }
    }
}
