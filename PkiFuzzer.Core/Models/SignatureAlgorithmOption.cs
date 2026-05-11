namespace PkiFuzzer.Core.Models
{
    public sealed class SignatureAlgorithmOption
    {
        public required string Code { get; init; }

        public required string DisplayName { get; init; }

        public bool IsLegacy { get; init; }

        public bool AllowedForCsr { get; init; } = true;

        public bool AllowedForCertificate { get; init; } = true;

        public override string ToString() => DisplayName;
    }
}
