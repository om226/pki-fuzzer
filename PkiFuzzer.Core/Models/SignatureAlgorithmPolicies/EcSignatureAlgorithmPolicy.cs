using PkiFuzzer.Core.Models.KeyTypes.Ec;

namespace PkiFuzzer.Core.Models.SignatureAlgorithmPolicies
{
    public static class EcSignatureAlgorithmPolicy
    {
        public static IReadOnlyList<SignatureAlgorithmOption> RecommendedFor256BitCurves { get; } =
        [
            new() { Code = "SHA256withECDSA", DisplayName = "SHA-256 with ECDSA" }
        ];

        public static IReadOnlyList<SignatureAlgorithmOption> RecommendedFor384BitCurves { get; } =
        [
            new() { Code = "SHA384withECDSA", DisplayName = "SHA-384 with ECDSA" }
        ];

        public static IReadOnlyList<SignatureAlgorithmOption> RecommendedFor521PlusBitCurves { get; } =
        [
            new() { Code = "SHA512withECDSA", DisplayName = "SHA-512 with ECDSA" }
        ];

        public static IReadOnlyList<SignatureAlgorithmOption> ExtendedSha2Algorithms { get; } =
        [
            new() { Code = "SHA224withECDSA", DisplayName = "SHA-224 with ECDSA" },
            new() { Code = "SHA256withECDSA", DisplayName = "SHA-256 with ECDSA" },
            new() { Code = "SHA384withECDSA", DisplayName = "SHA-384 with ECDSA" },
            new() { Code = "SHA512withECDSA", DisplayName = "SHA-512 with ECDSA" }
        ];

        public static IReadOnlyList<SignatureAlgorithmOption> LegacyAlgorithms { get; } =
        [
            new() { Code = "SHA1withECDSA", DisplayName = "SHA-1 with ECDSA", IsLegacy = true }
        ];

        public static IReadOnlyList<SignatureAlgorithmOption> GetRecommendedForCurve(EcCurveOption curve)
        {
            ArgumentNullException.ThrowIfNull(curve);

            return curve.KeySizeBits switch
            {
                <= 256 => RecommendedFor256BitCurves,
                <= 384 => RecommendedFor384BitCurves,
                _ => RecommendedFor521PlusBitCurves
            };
        }

        public static IReadOnlyList<SignatureAlgorithmOption> GetForCurve(
            EcCurveOption curve,
            bool includeLegacy,
            bool includeExtendedSha2Algorithms)
        {
            ArgumentNullException.ThrowIfNull(curve);

            IReadOnlyList<SignatureAlgorithmOption> algorithms =
                includeExtendedSha2Algorithms
                    ? ExtendedSha2Algorithms
                    : GetRecommendedForCurve(curve);

            return includeLegacy
                ? [.. algorithms, .. LegacyAlgorithms]
                : algorithms;
        }
    }
}
