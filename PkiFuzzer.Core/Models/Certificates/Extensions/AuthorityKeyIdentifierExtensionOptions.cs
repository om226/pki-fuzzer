using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Constants.Certificates;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class AuthorityKeyIdentifierExtensionOptions : CertificateExtensionOptionsBase
    {
        public override string Oid => X509Extensions.AuthorityKeyIdentifier.Id;

        public override string DisplayName => ExtensionsNames.AuthorityKeyIdentifier;

        public AuthorityKeyIdentifierSource Source { get; set; } =
            AuthorityKeyIdentifierSource.DerivedFromIssuerPublicKey;

        public string? CustomKeyIdentifierHex { get; set; }

        public bool AllowEmptyKeyIdentifier { get; set; }
    }
}
