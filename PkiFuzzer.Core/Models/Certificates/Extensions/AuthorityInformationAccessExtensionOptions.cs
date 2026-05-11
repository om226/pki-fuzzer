using Org.BouncyCastle.Asn1.X509;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class AuthorityInformationAccessExtensionOptions : CertificateExtensionOptionsBase
    {
        public override string Oid => X509Extensions.AuthorityInfoAccess.Id;

        public override string DisplayName => "Authority Information Access";

        public List<AuthorityInformationAccessEntry> AccessDescriptions { get; set; } = [];

        public bool AllowCustomAccessMethodOid { get; set; } = true;

        public bool AllowEmptyAccessLocationValue { get; set; }
    }
}