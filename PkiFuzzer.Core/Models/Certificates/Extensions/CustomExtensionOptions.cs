using PkiFuzzer.Core.Constants.Certificates;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class CustomExtensionOptions : CertificateExtensionOptionsBase
    {
        public string CustomOid { get; set; } = "1.2.3.4.5";

        public override string Oid => CustomOid;

        public override string DisplayName => ExtensionsNames.CustomExtension;

        public CustomExtensionValueMode ValueMode { get; set; } =
            CustomExtensionValueMode.Asn1Definition;

        public CustomExtensionRawEncoding RawEncoding { get; set; } =
            CustomExtensionRawEncoding.Hex;

        public string RawEncodedValue { get; set; } = "0500";

        public string Asn1DefinitionJson { get; set; } =
            """
            {
              "type": "Sequence",
              "children": [
                {
                  "type": "ObjectIdentifier",
                  "value": "1.2.3.4"
                },
                {
                  "type": "Utf8String",
                  "value": "example"
                }
              ]
            }
            """;
    }
}