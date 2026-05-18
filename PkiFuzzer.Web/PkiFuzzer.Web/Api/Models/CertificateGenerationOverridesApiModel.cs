namespace PkiFuzzer.Web.Api.Models
{
    public sealed class CertificateGenerationOverridesApiModel
    {
        public string? OutputMode { get; set; }

        public ApiKeyOptions? Key { get; set; }

        public ApiSubjectOptions? Subject { get; set; }

        public ApiValidityOptions? Validity { get; set; }

        public ApiSignatureOptions? Signature { get; set; }

        public ApiCsrOptions? Csr { get; set; }

        public ApiSerialNumberOptions? SerialNumber { get; set; }

        public ApiCaSigningOptions? CaSigning { get; set; }

        public ApiMalformedKeyEncodingOptions? MalformedKeyEncoding { get; set; }
    }
}