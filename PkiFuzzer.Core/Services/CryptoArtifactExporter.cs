using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.IO.Pem;
using Org.BouncyCastle.X509;
using PkiFuzzer.Core.Constants.Crypto;
using PkiFuzzer.Core.Constants.Export;
using PkiFuzzer.Core.Constants.Security;
using PkiFuzzer.Core.Interfaces.Export;
using PkiFuzzer.Core.Models.Export;
using System.Text;

namespace PkiFuzzer.Core.Services
{
    public class CryptoArtifactExporter : ICryptoArtifactExporter
    {
        private static readonly DerObjectIdentifier DefaultPrf = PkcsObjectIdentifiers.IdHmacWithSha256;

        public byte[] ExportCertificatePem(X509Certificate certificate)
        {
            using StringWriter stringWriter = new();
            Org.BouncyCastle.OpenSsl.PemWriter pemWriter = new(stringWriter);

            pemWriter.WriteObject(certificate);
            pemWriter.Writer.Flush();

            return Encoding.ASCII.GetBytes(stringWriter.ToString());
        }

        public byte[] ExportCsrPem(Pkcs10CertificationRequest csr)
        {
            if (csr == null)
            {
                return [];
            }

            return WritePem(new PemObject("CERTIFICATE REQUEST", csr.GetEncoded()));
        }

        public byte[] ExportEncryptedPrivateKeyPem(AsymmetricKeyParameter privateKey, string password)
        {
            ArgumentNullException.ThrowIfNull(privateKey);
            ArgumentException.ThrowIfNullOrWhiteSpace(password);

            Pkcs8Generator generator =
                new(privateKey, Pkcs8Generator.PbeSha1_3DES)
                {
                    Password = password.ToCharArray()
                };

            return WritePem(generator);
        }

        public byte[] ExportPkcs12(X509Certificate certificate,
                                   AsymmetricKeyParameter privateKey,
                                   string password,
                                   string alias,
                                   string encryptionAlgorithm = CryptoTags.TripleDesTag)
        {
            Pkcs12StoreBuilder storeBuilder = new();

            (DerObjectIdentifier keyAlgorithm, DerObjectIdentifier? prfAlgorithm) = GetEncryptionAlgorithm(encryptionAlgorithm);

            storeBuilder.SetCertAlgorithm(keyAlgorithm, prfAlgorithm);
            storeBuilder.SetKeyAlgorithm(keyAlgorithm, prfAlgorithm);

            if (!encryptionAlgorithm.Equals(CryptoTags.TripleDesTag))
            {
                storeBuilder.SetUseDerEncoding(true);
            }

            Pkcs12Store store = storeBuilder.Build();

            AsymmetricKeyEntry keyEntry = new(privateKey);

            X509CertificateEntry certEntry = new(certificate);
            X509CertificateEntry[] x509CertificateEntry = [certEntry];

            store.SetKeyEntry(alias, keyEntry, x509CertificateEntry);

            using MemoryStream ms = new();
            store.Save(ms, password.ToCharArray(), new SecureRandom());

            return ms.ToArray();
        }

        private static (DerObjectIdentifier KeyAlgorithm, DerObjectIdentifier? PrfAlgorithm) GetEncryptionAlgorithm(string encryptionAlgorithm)
        {
            return EncryptionMap.TryGetValue(encryptionAlgorithm, out (DerObjectIdentifier KeyAlgorithm, DerObjectIdentifier? PrfAlgorithm) value)
                ? value
                : (PkcsObjectIdentifiers.PbeWithShaAnd3KeyTripleDesCbc, null);
        }

        public byte[] ExportPublicKeyPem(AsymmetricKeyParameter publicKey)
        {
            ArgumentNullException.ThrowIfNull(publicKey);

            SubjectPublicKeyInfo publicKeyInfo =
                SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(publicKey);

            return WritePem(new PemObject("PUBLIC KEY", publicKeyInfo.GetEncoded()));
        }

        private static byte[] WritePem(object pemObjectOrGenerator)
        {
            using StringWriter stringWriter = new();
            Org.BouncyCastle.OpenSsl.PemWriter pemWriter = new(stringWriter);
            pemWriter.WriteObject(pemObjectOrGenerator);
            pemWriter.Writer.Flush();

            return Encoding.UTF8.GetBytes(stringWriter.ToString());
        }

        public GeneratedArtifactBundle ExportArtifacts(AsymmetricCipherKeyPair keyPair,
                                                       Pkcs10CertificationRequest pkcs10,
                                                       X509Certificate? x509Certificate)
        {
            byte[] encryptedPrivateKeyPemBytes = ExportEncryptedPrivateKeyPem(keyPair.Private, SecurityConstants.DefaultPassword);
            byte[] csrPemBytes = ExportCsrPem(pkcs10);
            byte[] publicKeyPemBytes = ExportPublicKeyPem(keyPair.Public);

            List<GeneratedArtifact> artifacts =
            [
                new GeneratedArtifact
                {
                    FileName = IdentityConstants.PrivateKeyEncryptedFileName,
                    Content = encryptedPrivateKeyPemBytes,
                    ContentType = ContentTypes.EncryptedPrivateKey
                },
                new GeneratedArtifact
                {
                    FileName = IdentityConstants.CsrFileName,
                    Content = csrPemBytes,
                    ContentType = ContentTypes.Pkcs10CertificationRequest
                },
                new GeneratedArtifact
                {
                    FileName = IdentityConstants.PublicKeyFileName,
                    Content = publicKeyPemBytes,
                    ContentType = ContentTypes.PublicKey
                }
            ];

            AddCertificateArtifacts(artifacts, x509Certificate, keyPair.Private);

            return new GeneratedArtifactBundle()
            {
                ArchiveFileName = IdentityConstants.DefaultArchiveName,
                Artifacts = artifacts
            };
        }

        private void AddCertificateArtifacts(List<GeneratedArtifact> artifacts,
                                             X509Certificate? certificate,
                                             AsymmetricKeyParameter privateKey)
        {
            if (certificate == null)
            {
                return;
            }

            byte[] certificatePemBytes = ExportCertificatePem(certificate);

            byte[] pkcs12Bytes = ExportPkcs12(certificate, privateKey, SecurityConstants.DefaultPassword, certificate.SerialNumber.ToString());

            artifacts.Add(new GeneratedArtifact
            {
                FileName = IdentityConstants.CertificateFileName,
                Content = certificatePemBytes,
                ContentType = ContentTypes.Certificate
            });

            artifacts.Add(new GeneratedArtifact
            {
                FileName = IdentityConstants.CrtFileName,
                Content = certificatePemBytes,
                ContentType = ContentTypes.Certificate
            });

            artifacts.Add(new GeneratedArtifact
            {
                FileName = IdentityConstants.Pkcs12FileName,
                Content = pkcs12Bytes,
                ContentType = ContentTypes.Pkcs12
            });
        }

        private static readonly Dictionary<string, (DerObjectIdentifier KeyAlgorithm, DerObjectIdentifier? PrfAlgorithm)> EncryptionMap
            = new(StringComparer.OrdinalIgnoreCase)
            {
                [CryptoTags.TripleDesTag] = (PkcsObjectIdentifiers.PbeWithShaAnd3KeyTripleDesCbc, null),
                [CryptoTags.DesTag] = (PkcsObjectIdentifiers.PbeWithShaAnd3KeyTripleDesCbc, null),
                [CryptoTags.Aes128Tag] = (NistObjectIdentifiers.IdAes128Cbc, DefaultPrf),
                [CryptoTags.Aes192Tag] = (NistObjectIdentifiers.IdAes192Cbc, DefaultPrf),
                [CryptoTags.Aes256Tag] = (NistObjectIdentifiers.IdAes256Cbc, DefaultPrf),
            };
    }
}
