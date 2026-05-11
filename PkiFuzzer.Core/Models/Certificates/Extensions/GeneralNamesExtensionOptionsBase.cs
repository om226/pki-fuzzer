namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public abstract class GeneralNamesExtensionOptionsBase : CertificateExtensionOptionsBase
    {
        public List<GeneralNameEntry> Names { get; set; } = [];

        public bool AllowEmptyGeneralNameValues { get; set; }
    }
}
