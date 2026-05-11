using PkiFuzzer.Core.Constants.Certificates;
using PkiFuzzer.Core.Constants.Oid;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class CtPrecertificatePoisonExtensionOptions : CertificateExtensionOptionsBase
    {
        public override string Oid => CertificateTransparencyObjectIdentifiers.PrecertificatePoison.Id;

        public override string DisplayName => ExtensionsNames.CtPrecertificatePoison;

        public bool UseMalformedEmptySequenceValue { get; set; }

        public bool UseMalformedUtf8StringValue { get; set; }

        public string? MalformedUtf8StringValue { get; set; } = "not-null";
    }
}