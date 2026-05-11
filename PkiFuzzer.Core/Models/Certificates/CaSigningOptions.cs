using PkiFuzzer.Core.Models.KeyTypes;

namespace PkiFuzzer.Core.Models.Certificates
{
    public sealed class CaSigningOptions
    {
        public CertificateIssuerSourceMode IssuerSourceMode { get; set; } = CertificateIssuerSourceMode.DummyIssuer;

        public string? UploadedCaPkcs12FileName { get; set; }

        public byte[]? UploadedCaPkcs12Content { get; set; }

        public string? UploadedCaPkcs12Password { get; set; }
        public KeyTypeBase? IssuerKeyType { get; set; }
    }
}