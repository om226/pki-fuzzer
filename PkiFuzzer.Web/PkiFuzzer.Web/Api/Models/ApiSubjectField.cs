namespace PkiFuzzer.Web.Api.Models
{
    public sealed class ApiSubjectField
    {
        public string Oid { get; set; } = string.Empty;

        public string? DisplayName { get; set; }

        public List<string> Values { get; set; } = [];

        public string? MultipleValueMode { get; set; }

        public string? Encoding { get; set; }
    }
}
