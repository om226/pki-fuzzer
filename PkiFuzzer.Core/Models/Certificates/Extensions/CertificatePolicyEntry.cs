namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class CertificatePolicyEntry
    {
        public string PolicyOid { get; set; } = string.Empty;

        public string DisplayName { get; set; } = string.Empty;

        public bool IncludeCpsUri { get; set; }

        public string? CpsUri { get; set; }

        public bool IncludeUserNotice { get; set; }

        public string? UserNoticeOrganization { get; set; }

        public string? UserNoticeNumbers { get; set; }

        public string? UserNoticeExplicitText { get; set; }

        public CertificatePolicyDisplayTextEncoding UserNoticeTextEncoding { get; set; } =
            CertificatePolicyDisplayTextEncoding.Utf8String;
    }
}
