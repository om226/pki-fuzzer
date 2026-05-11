using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Constants.Certificates;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class PolicyMappingsExtensionOptions : CertificateExtensionOptionsBase
    {
        public override string Oid => X509Extensions.PolicyMappings.Id;

        public override string DisplayName => ExtensionsNames.PolicyMappings;

        public List<PolicyMappingEntry> Mappings { get; set; } = [];

        public bool AllowEmptyExtension { get; set; }

        public bool AllowAnyPolicy { get; set; }

        public bool AllowEmptyPolicyOid { get; set; }

        public bool EncodeInvalidOidAsUtf8String { get; set; }
    }
}
