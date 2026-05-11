using System.Text;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Utilities.IO.Pem;
using PkiFuzzer.Core.Constants.Export;
using PkiFuzzer.Core.Interfaces.KeyFuzzing;
using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Models.Export;
using PkiFuzzer.Core.Models.KeyFuzzing;

namespace PkiFuzzer.Core.Services.KeyFuzzing
{
    public sealed class GeneratedArtifactMutator(
        IMalformedKeyEncodingService malformedKeyEncodingService) : IGeneratedArtifactMutator
    {
        public GeneratedArtifactBundle Mutate(
            GeneratedArtifactBundle bundle,
            CertificateBuildRequest request)
        {
            ArgumentNullException.ThrowIfNull(bundle);
            ArgumentNullException.ThrowIfNull(request);

            MalformedKeyEncodingOptions options = request.MalformedKeyEncoding;

            if (!options.Enabled ||
                options.SubjectPublicKeyInfoMode == MalformedSubjectPublicKeyInfoMode.None ||
                options.Targets == MalformedKeyEncodingTargets.None)
            {
                return bundle;
            }

            List<GeneratedArtifact> mutatedArtifacts = [];

            foreach (GeneratedArtifact artifact in bundle.Artifacts)
            {
                mutatedArtifacts.Add(MutateArtifactIfNeeded(artifact, request, options));
            }

            return new GeneratedArtifactBundle
            {
                ArchiveFileName = bundle.ArchiveFileName,
                Artifacts = mutatedArtifacts
            };
        }

        private GeneratedArtifact MutateArtifactIfNeeded(
            GeneratedArtifact artifact,
            CertificateBuildRequest request,
            MalformedKeyEncodingOptions options)
        {
            if (artifact.FileName == IdentityConstants.PublicKeyFileName &&
                options.Targets.HasFlag(MalformedKeyEncodingTargets.PublicKeyPem))
            {
                return WithContent(artifact, MutatePublicKeyPem(artifact.Content, request, options));
            }

            if (artifact.FileName == IdentityConstants.CsrFileName &&
                artifact.Content.Length > 0 &&
                options.Targets.HasFlag(MalformedKeyEncodingTargets.CsrSubjectPublicKeyInfo))
            {
                return WithContent(artifact, MutateCsrPem(artifact.Content, request, options));
            }

            if ((artifact.FileName == IdentityConstants.CertificateFileName ||
                 artifact.FileName == IdentityConstants.CrtFileName) &&
                options.Targets.HasFlag(MalformedKeyEncodingTargets.CertificateSubjectPublicKeyInfo))
            {
                return WithContent(artifact, MutateCertificatePem(artifact.Content, request, options));
            }

            return artifact;
        }

        private byte[] MutatePublicKeyPem(
            byte[] publicKeyPem,
            CertificateBuildRequest request,
            MalformedKeyEncodingOptions options)
        {
            PemObject pemObject = ReadPem(publicKeyPem);

            byte[] mutatedSpki = malformedKeyEncodingService.MutateSubjectPublicKeyInfo(
                pemObject.Content,
                request.KeyType,
                options.SubjectPublicKeyInfoMode);

            return WritePem(new PemObject(pemObject.Type, mutatedSpki));
        }

        private byte[] MutateCsrPem(
            byte[] csrPem,
            CertificateBuildRequest request,
            MalformedKeyEncodingOptions options)
        {
            PemObject pemObject = ReadPem(csrPem);

            Asn1Sequence certificationRequest = Asn1Sequence.GetInstance(
                Asn1Object.FromByteArray(pemObject.Content));

            Asn1Sequence certificationRequestInfo =
                Asn1Sequence.GetInstance(certificationRequest[0]);

            AlgorithmIdentifier signatureAlgorithm =
                AlgorithmIdentifier.GetInstance(certificationRequest[1]);

            DerBitString signature =
                DerBitString.GetInstance(certificationRequest[2]);

            Asn1Sequence mutatedCertificationRequestInfo =
                ReplaceImmediateSubjectPublicKeyInfo(certificationRequestInfo, request, options);

            DerSequence mutatedCertificationRequest = new(
                mutatedCertificationRequestInfo,
                signatureAlgorithm,
                signature);

            return WritePem(new PemObject(
                pemObject.Type,
                mutatedCertificationRequest.GetDerEncoded()));
        }

        private byte[] MutateCertificatePem(
            byte[] certificatePem,
            CertificateBuildRequest request,
            MalformedKeyEncodingOptions options)
        {
            PemObject pemObject = ReadPem(certificatePem);

            Asn1Sequence certificate = Asn1Sequence.GetInstance(
                Asn1Object.FromByteArray(pemObject.Content));

            Asn1Sequence tbsCertificate = Asn1Sequence.GetInstance(certificate[0]);

            AlgorithmIdentifier signatureAlgorithm =
                AlgorithmIdentifier.GetInstance(certificate[1]);

            DerBitString signature =
                DerBitString.GetInstance(certificate[2]);

            Asn1Sequence mutatedTbsCertificate =
                ReplaceImmediateSubjectPublicKeyInfo(tbsCertificate, request, options);

            DerSequence mutatedCertificate = new(
                mutatedTbsCertificate,
                signatureAlgorithm,
                signature);

            return WritePem(new PemObject(
                pemObject.Type,
                mutatedCertificate.GetDerEncoded()));
        }

        private DerSequence ReplaceImmediateSubjectPublicKeyInfo(Asn1Sequence sequence,
                                                                 CertificateBuildRequest request,
                                                                 MalformedKeyEncodingOptions options)
        {
            Asn1EncodableVector vector = [];
            bool replaced = false;

            for (int i = 0; i < sequence.Count; i++)
            {
                Asn1Encodable item = sequence[i];

                if (!replaced && TryReadSubjectPublicKeyInfo(item, out SubjectPublicKeyInfo? spki))
                {
                    if (spki == null)
                    {
                        throw new InvalidOperationException(
                            "Failed to parse SubjectPublicKeyInfo from the ASN.1 structure.");
                    }

                    byte[] mutatedSpki = malformedKeyEncodingService.MutateSubjectPublicKeyInfo(
                        spki.GetDerEncoded(),
                        request.KeyType,
                        options.SubjectPublicKeyInfoMode);

                    vector.Add(Asn1Object.FromByteArray(mutatedSpki));
                    replaced = true;
                }
                else
                {
                    vector.Add(item);
                }
            }

            if (!replaced)
            {
                throw new InvalidOperationException(
                    "Could not locate SubjectPublicKeyInfo in the generated ASN.1 structure.");
            }

            return new DerSequence(vector);
        }

        private static bool TryReadSubjectPublicKeyInfo(
            Asn1Encodable candidate,
            out SubjectPublicKeyInfo? spki)
        {
            spki = null;

            try
            {
                Asn1Sequence candidateSequence = Asn1Sequence.GetInstance(candidate);

                if (candidateSequence.Count != 2 || candidateSequence[1] is not DerBitString)
                {
                    return false;
                }

                AlgorithmIdentifier.GetInstance(candidateSequence[0]);

                spki = SubjectPublicKeyInfo.GetInstance(candidateSequence);

                return true;
            }
            catch
            {
                return false;
            }
        }

        private static GeneratedArtifact WithContent(
            GeneratedArtifact artifact,
            byte[] content)
        {
            return new GeneratedArtifact
            {
                FileName = artifact.FileName,
                Content = content,
                ContentType = artifact.ContentType
            };
        }

        private static PemObject ReadPem(byte[] pemBytes)
        {
            using StringReader reader = new(Encoding.ASCII.GetString(pemBytes));
            PemReader pemReader = new(reader);

            return pemReader.ReadPemObject()
                   ?? throw new InvalidOperationException(
                       "The artifact does not contain a PEM object.");
        }

        private static byte[] WritePem(PemObject pemObject)
        {
            using StringWriter stringWriter = new();
            PemWriter pemWriter = new(stringWriter);

            pemWriter.WriteObject(pemObject);
            pemWriter.Writer.Flush();

            return Encoding.ASCII.GetBytes(stringWriter.ToString());
        }
    }
}