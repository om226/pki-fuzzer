namespace PkiFuzzer.Web.Api.Models
{
    public sealed class ApiSignatureOptions
    {
        public string? CsrSignatureAlgorithmCode { get; set; }

        public string? CertificateSignatureAlgorithmCode { get; set; }
    }
}
