using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Constants.Certificates;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class NameConstraintsExtensionOptions : CertificateExtensionOptionsBase
    {
        public override string Oid => X509Extensions.NameConstraints.Id;

        public override string DisplayName => ExtensionsNames.NameConstraints;

        public List<NameConstraintSubtreeEntry> PermittedSubtrees { get; set; } = [];

        public List<NameConstraintSubtreeEntry> ExcludedSubtrees { get; set; } = [];

        public bool AllowEmptyExtension { get; set; }

        public bool AllowEmptySubtreeValue { get; set; }

        public bool AllowIpWithoutNetmask { get; set; }
    }
}
