using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.X509;
using PkiFuzzer.Core.Interfaces;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Interfaces.Csr;
using PkiFuzzer.Core.Interfaces.Export;
using PkiFuzzer.Core.Interfaces.KeyFuzzing;
using PkiFuzzer.Core.Interfaces.KeyGeneration;
using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;
using PkiFuzzer.Core.Models.Export;
using PkiFuzzer.Core.Models.Issuers;
using PkiFuzzer.Core.Models.KeyGeneration;
using PkiFuzzer.Core.Models.KeyTypes;
using System.Text;
using System.Text.Json;

namespace PkiFuzzer.Core.Generators.Export
{
    public class ArtifactsGenerator(IEnumerable<IKeyMaterialGenerator> keyMaterialGenerators,
                                    ICryptoArtifactExporter cryptoArtifactExporter,
                                    IPkcs10Generator pkcs10Generator,
                                    IX509CertificateGeneratorBuilder x509CertificateGeneratorBuilder,
                                    IIssuerMaterialResolver issuerMaterialResolver,
                                    IX509SubjectGenerator x509SubjectGenerator,
                                    IGeneratedArtifactMutator generatedArtifactMutator) : IArtifactsGenerator
    {
        private const string DefaultSignatureAlgorithm = "SHA256withRSA";

        public GeneratedArtifactBundle Generate(CertificateBuildRequest request)
        {
            Validate(request);

            request.Subject = x509SubjectGenerator.ConstructSubject(request.SubjectOptions);

            string csrSignatureAlgorithm = request.CsrSignatureAlgorithm?.Code ?? DefaultSignatureAlgorithm;
            string certificateSignatureAlgorithm = request.CertificateSignatureAlgorithm?.Code ?? csrSignatureAlgorithm;

            IKeyMaterialGenerator keyMaterialGenerator = ResolveKeyMaterialGenerator(request.KeyType,
                                                                                     request.KeyGenSpec);

            AsymmetricCipherKeyPair subjectKeyPair = keyMaterialGenerator.Generate(request.KeyGenSpec);

            Pkcs10CertificationRequest pkcs10 = pkcs10Generator.SupportsCsrGeneration(request.KeyType)
                .UseSubject(request.Subject)
                .WithSignatureAlgorithm(csrSignatureAlgorithm)
                .CreatePkcs10CertificationRequest(subjectKeyPair);

            X509Certificate? x509Certificate = request.OutputMode switch
            {
                CertificateOutputMode.CsrOnly => null,

                CertificateOutputMode.SelfSignedCertificate => CreateSelfSignedCertificate(
                    request,
                    subjectKeyPair,
                    csrSignatureAlgorithm),

                CertificateOutputMode.CaSignedCertificate => CreateCaSignedCertificate(
                    request,
                    subjectKeyPair,
                    certificateSignatureAlgorithm),

                _ => throw new NotSupportedException(
                    $"Unsupported output mode: {request.OutputMode}")
            };

            GeneratedArtifactBundle bundle = cryptoArtifactExporter.ExportArtifacts(subjectKeyPair,
                                                                                    pkcs10,
                                                                                    x509Certificate);

            bundle = AddSignedCertificateTimestampLogArtifacts(bundle, request);

            return generatedArtifactMutator.Mutate(bundle, request);
        }


        private static GeneratedArtifactBundle AddSignedCertificateTimestampLogArtifacts(GeneratedArtifactBundle bundle,
                                                                                         CertificateBuildRequest request)
        {
            List<GeneratedArtifact> artifacts = bundle.Artifacts.ToList();

            List<GeneratedSctLogPublicKeyInfo> generatedLogs = [.. request.Extensions.Extensions
                .OfType<SignedCertificateTimestampListExtensionOptions>()
                .SelectMany(extension => extension.GeneratedLogPublicKeys)];

            if (generatedLogs.Count == 0)
            {
                return bundle;
            }

            JsonSerializerOptions jsonOptions = new()
            {
                WriteIndented = true
            };

            artifacts.Add(new GeneratedArtifact
            {
                FileName = "ct/sct-log-public-keys.json",
                Content = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(generatedLogs, jsonOptions)),
                ContentType = "application/json"
            });

            foreach (GeneratedSctLogPublicKeyInfo log in generatedLogs)
            {
                if (!string.IsNullOrWhiteSpace(log.DeclaredLogPublicKeyPem))
                {
                    artifacts.Add(new GeneratedArtifact
                    {
                        FileName = $"ct/sct-{log.SctIndex:D2}-declared-log-public-key.pem",
                        Content = Encoding.ASCII.GetBytes(log.DeclaredLogPublicKeyPem),
                        ContentType = "application/x-pem-file"
                    });
                }

                artifacts.Add(new GeneratedArtifact
                {
                    FileName = $"ct/sct-{log.SctIndex:D2}-signing-log-public-key.pem",
                    Content = Encoding.ASCII.GetBytes(log.SigningLogPublicKeyPem),
                    ContentType = "application/x-pem-file"
                });
            }

            return new GeneratedArtifactBundle
            {
                ArchiveFileName = bundle.ArchiveFileName,
                Artifacts = artifacts
            };
        }

        private X509Certificate? CreateCaSignedCertificate(CertificateBuildRequest request,
                                                          AsymmetricCipherKeyPair subjectKeyPair,
                                                          string signatureAlgorithm)
        {
            IssuerMaterial issuerMaterial = issuerMaterialResolver.Resolve(request);

            return GenerateCertificate(request,
                                       issuerMaterial.KeyPair,
                                       subjectKeyPair,
                                       signatureAlgorithm,
                                       issuerMaterial.Certificate.SubjectDN,
                                       issuerMaterial.Certificate);
        }

        private X509Certificate? CreateSelfSignedCertificate(CertificateBuildRequest request,
                                                             AsymmetricCipherKeyPair subjectKeyPair,
                                                             string signatureAlgorithm)
        {
            if (!request.KeyType.SupportsSigning)
            {
                throw new InvalidOperationException("The key type does not support signing.");
            }

            return GenerateCertificate(request, subjectKeyPair, subjectKeyPair, signatureAlgorithm, request.Subject, null);
        }

        private X509Certificate? GenerateCertificate(CertificateBuildRequest request,
                                                     AsymmetricCipherKeyPair issuerKeyPair,
                                                     AsymmetricCipherKeyPair subjectKeyPair,
                                                     string signatureAlgorithm,
                                                     X509Name issuerDN,
                                                     X509Certificate? issuerCertificate)
        {
            IX509CertificateGenerator certGenerator = x509CertificateGeneratorBuilder
                .UseSubject(request.Subject)
                .UseIssuerKeyPair(issuerKeyPair)
                .UsePublicKey(subjectKeyPair.Public)
                .UseIssuerCertificate(issuerCertificate)
                .UseSerialNumber(request.SerialNumberOptions)
                .WithSignatureAlgorithm(signatureAlgorithm)
                .WithIssuerDN(issuerDN)
                .WithExtensions(request.Extensions)
                .Build();

            return certGenerator.GenerateCertificate(request.Validity);
        }

        private IKeyMaterialGenerator ResolveKeyMaterialGenerator(KeyTypeBase keyType,
                                                                  KeyGenSpecBase keyGenSpec)
        {
            IKeyMaterialGenerator? generator = keyMaterialGenerators.FirstOrDefault(g => g.CanHandle(keyType, keyGenSpec));

            return generator is null
                ? throw new NotSupportedException(
                    $"No key material generator registered for key type '{keyType.GetType().Name}' and spec '{keyGenSpec.GetType().Name}'.")
                : generator;
        }

        private static void Validate(CertificateBuildRequest request)
        {
            ArgumentNullException.ThrowIfNull(request);
            ArgumentNullException.ThrowIfNull(request.KeyType);
            ArgumentNullException.ThrowIfNull(request.KeyGenSpec);
            ArgumentNullException.ThrowIfNull(request.Subject);
        }
    }
}