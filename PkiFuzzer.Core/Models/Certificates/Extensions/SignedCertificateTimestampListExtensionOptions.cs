using PkiFuzzer.Core.Constants.Certificates;
using PkiFuzzer.Core.Constants.Oid;
using System.Text.Json.Serialization;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class SignedCertificateTimestampListExtensionOptions : CertificateExtensionOptionsBase
    {
        public string ExtensionOid { get; } = CertificateTransparencyObjectIdentifiers.SctListExtension.Id;

        public override string Oid => ExtensionOid;

        public override string DisplayName => ExtensionsNames.SignedCertificateTimestampList;

        public List<SignedCertificateTimestampOptions> SignedCertificateTimestamps { get; set; } = [];

        public bool UseEmptySctList { get; set; }

        public bool UseRandomExtensionBytes { get; set; }

        public bool EncodeAsAsn1Sequence { get; set; }

        public bool DoubleWrapOctetString { get; set; }

        public bool UseMalformedListLength { get; set; }

        public bool UseMalformedSctLength { get; set; }

        public bool AddTrailingBytes { get; set; }

        public bool OmitSctItemLengthPrefixes { get; set; }

        [JsonIgnore]
        public List<GeneratedSctLogPublicKeyInfo> GeneratedLogPublicKeys { get; } = [];
    }
}