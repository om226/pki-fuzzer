using Org.BouncyCastle.Asn1.X509;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class SubjectKeyIdentifierExtensionOptions : CertificateExtensionOptionsBase
    {
        public override string Oid => X509Extensions.SubjectKeyIdentifier.Id;

        public override string DisplayName => "Subject Key Identifier";

        public SubjectKeyIdentifierSource Source { get; set; } =
            SubjectKeyIdentifierSource.DerivedFromSubjectPublicKey;

        public string? CustomKeyIdentifierHex { get; set; }

        public bool AllowEmptyKeyIdentifier { get; set; }
    }
}
