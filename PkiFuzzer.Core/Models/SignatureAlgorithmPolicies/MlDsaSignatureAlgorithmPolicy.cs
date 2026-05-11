using PkiFuzzer.Core.Constants.Crypto;
using PkiFuzzer.Core.Models.KeyTypes.MlDsa;

namespace PkiFuzzer.Core.Models.SignatureAlgorithmPolicies
{
    public static class MlDsaSignatureAlgorithmPolicy
    {
        public static IReadOnlyList<SignatureAlgorithmOption> RecommendedForMlDsa44 { get; } =
        [
            new()
            {
                Code = MlDsaParameterSets.MlDsa44,
                DisplayName = MlDsaParameterSets.MlDsa44
            }
        ];

        public static IReadOnlyList<SignatureAlgorithmOption> RecommendedForMlDsa65 { get; } =
        [
            new()
            {
                Code = MlDsaParameterSets.MlDsa65,
                DisplayName = MlDsaParameterSets.MlDsa65
            }
        ];

        public static IReadOnlyList<SignatureAlgorithmOption> RecommendedForMlDsa87 { get; } =
        [
            new()
            {
                Code = MlDsaParameterSets.MlDsa87,
                DisplayName = MlDsaParameterSets.MlDsa87
            }
        ];

        public static IReadOnlyList<SignatureAlgorithmOption> GetRecommendedForParameterSet(
            MlDsaParameterSetOption parameterSet)
        {
            ArgumentNullException.ThrowIfNull(parameterSet);

            return parameterSet.Code switch
            {
                MlDsaParameterSets.MlDsa44 => RecommendedForMlDsa44,
                MlDsaParameterSets.MlDsa65 => RecommendedForMlDsa65,
                MlDsaParameterSets.MlDsa87 => RecommendedForMlDsa87,

                _ => throw new ArgumentException(
                    $"Unsupported ML-DSA parameter set: {parameterSet.Code}.",
                    nameof(parameterSet))
            };
        }

        public static IReadOnlyList<SignatureAlgorithmOption> GetForParameterSet(
            MlDsaParameterSetOption parameterSet)
        {
            ArgumentNullException.ThrowIfNull(parameterSet);

            return GetRecommendedForParameterSet(parameterSet);
        }
    }
}
