namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class GeneralNameEntry
    {
        public GeneralNameKind Kind { get; set; } = GeneralNameKind.DnsName;

        public string Value { get; set; } = string.Empty;

        public string? OtherNameTypeOid { get; set; }

        public SubjectFieldEncoding OtherNameEncoding { get; set; } = SubjectFieldEncoding.Utf8String;

        public string? EdiPartyNameAssigner { get; set; }

        public string? EdiPartyName { get; set; }

        public SubjectFieldEncoding EdiPartyNameEncoding { get; set; } = SubjectFieldEncoding.Utf8String;
        public SubjectFieldEncoding EdiPartyNameAssignerEncoding { get; set; } = SubjectFieldEncoding.Utf8String;
    }
}
