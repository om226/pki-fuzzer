using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class X509ExtensionBuildContext
    {
        public required AsymmetricKeyParameter SubjectPublicKey { get; init; }

        public AsymmetricKeyParameter? IssuerPublicKey { get; init; }
        public X509Certificate? IssuerCertificate { get; init; }
        public X509Name? IssuerName { get; init; }

        public BigInteger? IssuerSerialNumber { get; init; }

        public BigInteger? CertificateSerialNumber { get; init; }
        public X509Name? SubjectName { get; init; }
        public DateTime? NotBefore { get; init; }
        public DateTime? NotAfter { get; init; }
    }
}