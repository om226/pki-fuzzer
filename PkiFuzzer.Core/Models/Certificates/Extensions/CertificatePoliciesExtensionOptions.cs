using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Constants.Certificates;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class CertificatePoliciesExtensionOptions : CertificateExtensionOptionsBase
    {
        public override string Oid => X509Extensions.CertificatePolicies.Id;

        public override string DisplayName => ExtensionsNames.CertificatePolicies;

        public List<CertificatePolicyEntry> Policies { get; set; } = [];

        public bool AllowEmptyPoliciesSequence { get; set; }

        public bool AllowDuplicatePolicyOids { get; set; }

        public bool AllowEmptyCpsUri { get; set; }

        public bool AllowEmptyUserNotice { get; set; }
    }
}
