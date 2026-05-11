namespace PkiFuzzer.Core.Models.Certificates
{
    public sealed class SubjectFieldEntry
    {
        public string Oid { get; set; } = string.Empty;

        public string DisplayName { get; set; } = string.Empty;

        public List<string> Values { get; set; } = [];

        public SubjectMultipleValueMode MultipleValueMode { get; set; } =
            SubjectMultipleValueMode.MultipleFieldInstances;

        public SubjectFieldEncoding Encoding { get; set; } =
            SubjectFieldEncoding.Default;
    }
}
