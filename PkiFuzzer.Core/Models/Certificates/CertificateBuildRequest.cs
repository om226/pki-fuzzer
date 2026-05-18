using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Models.Certificates.Extensions;
using PkiFuzzer.Core.Models.KeyFuzzing;
using PkiFuzzer.Core.Models.KeyGeneration;
using PkiFuzzer.Core.Models.KeyTypes;

namespace PkiFuzzer.Core.Models.Certificates
{
    public class CertificateBuildRequest
    {
        public KeyTypeBase KeyType { get; set; } = default!;

        public X509Name Subject { get; set; } = default!;

        public KeyGenSpecBase KeyGenSpec { get; set; } = default!;

        public SignatureAlgorithmOption? CsrSignatureAlgorithm { get; set; }
        public SignatureAlgorithmOption? CertificateSignatureAlgorithm { get; set; }

        public bool GenerateCsr { get; set; } = true;

        public bool IncludeExtensionsInCsr { get; set; } = true;

        public bool GenerateCertificate { get; set; } = true;

        public CertificateOutputMode OutputMode { get; set; } = CertificateOutputMode.SelfSignedCertificate;

        public CaSigningOptions CaSigning { get; set; } = new();

        public CertificateValidityOptions Validity { get; set; } = new();

        public CertificateSubjectOptions SubjectOptions { get; set; } = new();

        public CertificateExtensionsOptions Extensions { get; set; } = new();
        public CertificateSerialNumberOptions SerialNumberOptions { get; set; } = new();
        public MalformedKeyEncodingOptions MalformedKeyEncoding { get; set; } = new();
    }
}
