using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Constants.Certificates;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class SubjectDirectoryAttributesExtensionOptions : CertificateExtensionOptionsBase
    {
        private const string _oug140OidBase = "1.2.3.4";

        public override string Oid => X509Extensions.SubjectDirectoryAttributes.Id;

        public override string DisplayName => ExtensionsNames.SubjectDirectoryAttributes;

        public List<SubjectDirectoryAttributeEntry> Attributes { get; set; } 
            = Oug140SubjectDirectoryAttributeFactory.CreateArchitectWithSigningRightSample(_oug140OidBase);

        public bool AllowEmptyExtension { get; set; }

        public bool AllowDuplicateAttributeOids { get; set; } = true;

        public bool AllowEmptyAttributeOid { get; set; }

        public bool AllowEmptyAttributeValue { get; set; }

        public bool EncodeInvalidOidAsUtf8StringForNegativeTesting { get; set; }

        public bool EnforceOug140Max64Characters { get; set; }

        public string Oug140OidBase { get; set; } = _oug140OidBase;

        /// <summary>
        /// When enabled, the attribute type is encoded as UTF8String instead of OBJECT IDENTIFIER.
        /// This deliberately creates a malformed Subject Directory Attributes extension for negative testing.
        /// </summary>
        public bool UseMalformedAttributeTypeEncoding { get; set; }
    }
}