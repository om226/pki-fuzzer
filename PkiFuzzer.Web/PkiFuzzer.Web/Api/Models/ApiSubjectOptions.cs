namespace PkiFuzzer.Web.Api.Models
{
    public sealed class ApiSubjectOptions
    {
        public string? Mode { get; set; }

        public List<ApiSubjectField> Fields { get; set; } = [];
    }
}
