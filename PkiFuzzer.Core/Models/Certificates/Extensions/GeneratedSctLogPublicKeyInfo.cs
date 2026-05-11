namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class GeneratedSctLogPublicKeyInfo
    {
        public int SctIndex { get; set; }

        public string DisplayName { get; set; } = string.Empty;

        public string LogKeyType { get; set; } = string.Empty;

        public string DeclaredLogIdHex { get; set; } = string.Empty;

        public string? DeclaredLogPublicKeyPem { get; set; }

        public string SigningLogIdHex { get; set; } = string.Empty;

        public string SigningLogPublicKeyPem { get; set; } = string.Empty;

        public bool DeclaredLogIdMatchesDeclaredPublicKey { get; set; }

        public bool SignatureUsesDifferentKey { get; set; }

        public string HashAlgorithmMode { get; set; } = string.Empty;

        public string SignatureAlgorithmMode { get; set; } = string.Empty;

        public string SignatureMode { get; set; } = string.Empty;
    }
}