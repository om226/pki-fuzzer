namespace PkiFuzzer.Web.Api.Models
{
    public sealed class ApiCaSigningOptions
    {
        public string? IssuerSourceMode { get; set; }

        public string? UploadedCaPkcs12FileName { get; set; }

        public string? UploadedCaPkcs12Base64 { get; set; }

        public string? UploadedCaPkcs12Password { get; set; }

        public string? IssuerKeyType { get; set; }
    }
}
