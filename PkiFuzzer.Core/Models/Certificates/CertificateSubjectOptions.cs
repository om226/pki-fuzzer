namespace PkiFuzzer.Core.Models.Certificates
{
    public sealed class CertificateSubjectOptions
    {
        public SubjectMode Mode { get; set; } = SubjectMode.Normal;

        public List<SubjectFieldEntry> Fields { get; set; } = [];
    }
}
