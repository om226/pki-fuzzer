using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.X509;
using PkiFuzzer.Core.Constants.Crypto;
using PkiFuzzer.Core.Models.Export;

namespace PkiFuzzer.Core.Interfaces.Export
{
    public interface ICryptoArtifactExporter
    {
        byte[] ExportCertificatePem(X509Certificate certificate);

        byte[] ExportEncryptedPrivateKeyPem(AsymmetricKeyParameter privateKey, string password);

        byte[] ExportCsrPem(Pkcs10CertificationRequest csr);

        byte[] ExportPublicKeyPem(AsymmetricKeyParameter publicKey);

        byte[] ExportPkcs12(X509Certificate certificate,
                            AsymmetricKeyParameter privateKey,
                            string password,
                            string alias,
                            string encryptionAlgorithm = CryptoTags.TripleDesTag);

        GeneratedArtifactBundle ExportArtifacts(AsymmetricCipherKeyPair keyPair,
                                                Pkcs10CertificationRequest pkcs10,
                                                X509Certificate? x509Certificate);
    }
}
