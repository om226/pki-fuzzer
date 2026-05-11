using PkiFuzzer.Core.Models.KeyTypes;

namespace PkiFuzzer.Core.Models.Issuers
{
    public sealed class UploadedCaPkcs12InspectionResult
    {
        public required KeyTypeBase KeyType { get; init; }

        public required string Subject { get; init; }

        public required IReadOnlyCollection<SignatureAlgorithmOption> SupportedSignatureAlgorithms { get; init; }
    }
}
