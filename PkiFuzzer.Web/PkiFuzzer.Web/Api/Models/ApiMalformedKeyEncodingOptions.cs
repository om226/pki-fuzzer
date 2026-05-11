namespace PkiFuzzer.Web.Api.Models
{
    public sealed class ApiMalformedKeyEncodingOptions
    {
        public bool? Enabled { get; set; }

        public string? Targets { get; set; }

        public string? SubjectPublicKeyInfoMode { get; set; }
    }
}
