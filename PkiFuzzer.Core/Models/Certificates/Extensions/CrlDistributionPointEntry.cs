namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class CrlDistributionPointEntry
    {
        public CrlDistributionPointNameMode NameMode { get; set; } =
            CrlDistributionPointNameMode.FullName;

        public List<GeneralNameEntry> FullNameNames { get; set; } = [];

        public string? RelativeNameOid { get; set; }

        public string? RelativeNameDisplayName { get; set; }

        public string? RelativeNameValue { get; set; }

        public SubjectFieldEncoding RelativeNameEncoding { get; set; } =
            SubjectFieldEncoding.Utf8String;

        public List<CrlReasonFlag> Reasons { get; set; } = [];

        public List<GeneralNameEntry> CrlIssuerNames { get; set; } = [];
    }
}
