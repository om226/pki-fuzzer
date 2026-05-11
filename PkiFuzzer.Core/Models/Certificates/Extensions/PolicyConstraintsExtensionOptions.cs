using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Constants.Certificates;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class PolicyConstraintsExtensionOptions : CertificateExtensionOptionsBase
    {
        public override string Oid => X509Extensions.PolicyConstraints.Id;

        public override string DisplayName => ExtensionsNames.PolicyConstraints;

        public bool IncludeRequireExplicitPolicy { get; set; }

        public int RequireExplicitPolicy { get; set; }

        public bool IncludeInhibitPolicyMapping { get; set; }

        public int InhibitPolicyMapping { get; set; }

        public bool AllowEmptyExtension { get; set; }

        public bool GenerateNegativeRequireExplicitPolicy { get; set; }

        public bool GenerateNegativeInhibitPolicyMapping { get; set; }

        public bool UseInvalidRequireExplicitPolicyTag { get; set; }

        public bool UseInvalidInhibitPolicyMappingTag { get; set; }

        public bool UseExplicitTaggingForRequireExplicitPolicy { get; set; }

        public bool UseExplicitTaggingForInhibitPolicyMapping { get; set; }

        public bool EncodeExtensionAsUtf8String { get; set; }
    }
}