using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Constants.Certificates;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class InhibitAnyPolicyExtensionOptions : CertificateExtensionOptionsBase
    {
        public override string Oid => X509Extensions.InhibitAnyPolicy.Id;

        public override string DisplayName => ExtensionsNames.InhibitAnyPolicy;

        public int SkipCerts { get; set; }

        public bool AllowNegativeSkipCerts { get; set; }

        public bool EncodeSkipCertsAsUtf8String { get; set; }
    }
}