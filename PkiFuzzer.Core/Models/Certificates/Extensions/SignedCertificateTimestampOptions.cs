namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class SignedCertificateTimestampOptions
    {
        public string DisplayName { get; set; } = "Fake CT log";

        public SctVersionMode VersionMode { get; set; } = SctVersionMode.V1;

        public SctLogKeyType LogKeyType { get; set; } = SctLogKeyType.EcdsaP256;

        public SctTimestampMode TimestampMode { get; set; } = SctTimestampMode.CurrentTime;

        public DateTime? CustomTimestampUtc { get; set; }

        public ulong? RawTimestampMilliseconds { get; set; }

        public SctLogIdMode LogIdMode { get; set; } = SctLogIdMode.FromLogPublicKey;

        public SctHashAlgorithmMode HashAlgorithmMode { get; set; } = SctHashAlgorithmMode.Sha256;

        public SctSignatureAlgorithmMode SignatureAlgorithmMode { get; set; } = SctSignatureAlgorithmMode.MatchLogKey;

        public SctSignatureMode SignatureMode { get; set; } = SctSignatureMode.Valid;

        public bool IncludeExtensions { get; set; }

        public string ExtensionsHex { get; set; } = "DEADBEEF";

        public bool UseMalformedExtensionsLength { get; set; }

        public bool DuplicatePreviousSct { get; set; }
    }
}