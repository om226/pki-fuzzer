using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Constants.Certificates;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class BasicConstraintsExtensionOptions : CertificateExtensionOptionsBase
    {
        public override string Oid => X509Extensions.BasicConstraints.Id;

        public override string DisplayName => ExtensionsNames.BasicConstraints;

        public bool IsCertificateAuthority { get; set; }

        public bool IncludePathLengthConstraint { get; set; }

        public int PathLengthConstraint { get; set; }
    }
}
