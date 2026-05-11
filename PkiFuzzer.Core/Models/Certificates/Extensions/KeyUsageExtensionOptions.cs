using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Constants.Certificates;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class KeyUsageExtensionOptions : CertificateExtensionOptionsBase
    {
        public override string Oid => X509Extensions.KeyUsage.Id;

        public override string DisplayName => ExtensionsNames.KeyUsage;

        public bool DigitalSignature { get; set; }

        public bool NonRepudiation { get; set; }

        public bool KeyEncipherment { get; set; }

        public bool DataEncipherment { get; set; }

        public bool KeyAgreement { get; set; }

        public bool KeyCertSign { get; set; }

        public bool CrlSign { get; set; }

        public bool EncipherOnly { get; set; }

        public bool DecipherOnly { get; set; }
    }
}
