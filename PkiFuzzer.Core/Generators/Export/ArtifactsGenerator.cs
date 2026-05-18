using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.X509;
using PkiFuzzer.Core.Generators.Certificates;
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

        private static readonly JsonSerializerOptions SctLogJsonOptions = new()
        {
            WriteIndented = true
        };

        public GeneratedArtifactBundle Generate(CertificateBuildRequest request)
        {
            Validate(request);

            request.Subject = x509SubjectGenerator.ConstructSubject(request.SubjectOptions);

            string csrSignatureAlgorithm = request.CsrSignatureAlgorithm?.Code ?? DefaultSignatureAlgorithm;
            string certificateSignatureAlgorithm = request.CertificateSignatureAlgorithm?.Code ?? csrSignatureAlgorithm;

            IKeyMaterialGenerator keyMaterialGenerator = ResolveKeyMaterialGenerator(request.KeyType,
                                                                                     request.KeyGenSpec);

            AsymmetricCipherKeyPair subjectKeyPair = keyMaterialGenerator.Generate(request.KeyGenSpec);

            IssuerMaterial? issuerMaterial = request.OutputMode == CertificateOutputMode.CaSignedCertificate
                ? issuerMaterialResolver.Resolve(request)
                : null;

            bool buildCsrExtensionRequest = request.IncludeExtensionsInCsr && request.Extensions.Extensions.Count > 0;

            BigInteger? certificateSerialNumber = request.OutputMode == CertificateOutputMode.CsrOnly && !buildCsrExtensionRequest
                ? null
                : CertificateSerialNumberGenerator.Generate(request.SerialNumberOptions);

            X509ExtensionBuildContext csrExtensionBuildContext = CreateCsrExtensionBuildContext(
                request,
                subjectKeyPair,
                issuerMaterial,
                certificateSerialNumber);

            Pkcs10CertificationRequest pkcs10 = pkcs10Generator.SupportsCsrGeneration(request.KeyType)
                .UseSubject(request.Subject)
                .WithSignatureAlgorithm(csrSignatureAlgorithm)
                .WithExtensionRequest(request.Extensions, csrExtensionBuildContext, request.IncludeExtensionsInCsr)
                .CreatePkcs10CertificationRequest(subjectKeyPair);

            X509Certificate? x509Certificate = request.OutputMode switch
            {
                CertificateOutputMode.CsrOnly => null,

                CertificateOutputMode.SelfSignedCertificate => CreateSelfSignedCertificate(
                    request,
                    subjectKeyPair,
                    csrSignatureAlgorithm,
                    certificateSerialNumber!),

                CertificateOutputMode.CaSignedCertificate => CreateCaSignedCertificate(
                    request,
                    issuerMaterial!,
                    subjectKeyPair,
                    certificateSignatureAlgorithm,
                    certificateSerialNumber!),

                _ => throw new NotSupportedException(
                    $"Unsupported output mode: {request.OutputMode}")
            };

            GeneratedArtifactBundle bundle = cryptoArtifactExporter.ExportArtifacts(subjectKeyPair,
                                                                                    pkcs10,
                                                                                    x509Certificate);

            bundle = AddSignedCertificateTimestampLogArtifacts(bundle, request);

            return generatedArtifactMutator.Mutate(bundle, request);
        }

        private static X509ExtensionBuildContext CreateCsrExtensionBuildContext(CertificateBuildRequest request,
                                                                                AsymmetricCipherKeyPair subjectKeyPair,
                                                                                IssuerMaterial? issuerMaterial,
                                                                                BigInteger? certificateSerialNumber)
        {
            AsymmetricKeyParameter? issuerPublicKey = null;
            X509Name? issuerName = null;
            BigInteger? issuerSerialNumber = null;

            if (request.OutputMode is CertificateOutputMode.CsrOnly or CertificateOutputMode.SelfSignedCertificate)
            {
                issuerPublicKey = subjectKeyPair.Public;
                issuerName = request.Subject;
                issuerSerialNumber = certificateSerialNumber;
            }

            if (request.OutputMode == CertificateOutputMode.CaSignedCertificate && issuerMaterial is not null)
            {
                issuerPublicKey = issuerMaterial.KeyPair.Public;
                issuerName = issuerMaterial.Certificate.SubjectDN;
                issuerSerialNumber = issuerMaterial.Certificate.SerialNumber;
            }

            return new X509ExtensionBuildContext
            {
                SubjectPublicKey = subjectKeyPair.Public,
                IssuerPublicKey = issuerPublicKey,
                IssuerCertificate = issuerMaterial?.Certificate,
                IssuerName = issuerName,
                IssuerSerialNumber = issuerSerialNumber,
                CertificateSerialNumber = certificateSerialNumber,
                SubjectName = request.Subject,
                NotBefore = request.Validity.StartDate,
                NotAfter = request.Validity.EndDate
            };
        }

        private static GeneratedArtifactBundle AddSignedCertificateTimestampLogArtifacts(GeneratedArtifactBundle bundle,
                                                                                         CertificateBuildRequest request)
        {
            List<GeneratedArtifact> artifacts = [.. bundle.Artifacts];

            List<GeneratedSctLogPublicKeyInfo> generatedLogs = [.. request.Extensions.Extensions
                .OfType<SignedCertificateTimestampListExtensionOptions>()
                .SelectMany(extension => extension.GeneratedLogPublicKeys)];

            if (generatedLogs.Count == 0)
            {
                return bundle;
            }

            artifacts.Add(new GeneratedArtifact
            {
                FileName = "ct/sct-log-public-keys.json",
                Content = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(generatedLogs, SctLogJsonOptions)),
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
                                                          IssuerMaterial issuerMaterial,
                                                          AsymmetricCipherKeyPair subjectKeyPair,
                                                          string signatureAlgorithm,
                                                          BigInteger certificateSerialNumber)
        {
            return GenerateCertificate(request,
                                       issuerMaterial.KeyPair,
                                       subjectKeyPair,
                                       signatureAlgorithm,
                                       issuerMaterial.Certificate.SubjectDN,
                                       issuerMaterial.Certificate,
                                       certificateSerialNumber);
        }

        private X509Certificate? CreateSelfSignedCertificate(CertificateBuildRequest request,
                                                             AsymmetricCipherKeyPair subjectKeyPair,
                                                             string signatureAlgorithm,
                                                             BigInteger certificateSerialNumber)
        {
            if (!request.KeyType.SupportsSigning)
            {
                throw new InvalidOperationException("The key type does not support signing.");
            }

            return GenerateCertificate(request,
                                       subjectKeyPair,
                                       subjectKeyPair,
                                       signatureAlgorithm,
                                       request.Subject,
                                       null,
                                       certificateSerialNumber);
        }

        private X509Certificate? GenerateCertificate(CertificateBuildRequest request,
                                                     AsymmetricCipherKeyPair issuerKeyPair,
                                                     AsymmetricCipherKeyPair subjectKeyPair,
                                                     string signatureAlgorithm,
                                                     X509Name issuerDN,
                                                     X509Certificate? issuerCertificate,
                                                     BigInteger certificateSerialNumber)
        {
            IX509CertificateGenerator certGenerator = x509CertificateGeneratorBuilder
                .UseSubject(request.Subject)
                .UseIssuerKeyPair(issuerKeyPair)
                .UsePublicKey(subjectKeyPair.Public)
                .UseIssuerCertificate(issuerCertificate)
                .UseSerialNumber(certificateSerialNumber)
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
