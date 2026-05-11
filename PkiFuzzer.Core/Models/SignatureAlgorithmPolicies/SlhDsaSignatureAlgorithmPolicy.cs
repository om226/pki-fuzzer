using PkiFuzzer.Core.Models.KeyTypes.SlhDsa;

namespace PkiFuzzer.Core.Models.SignatureAlgorithmPolicies
{
    public static class SlhDsaSignatureAlgorithmPolicy
    {
        public static IReadOnlyList<SignatureAlgorithmOption> GetRecommendedForParameterSet(
            SlhDsaParameterSetOption parameterSet)
        {
            ArgumentNullException.ThrowIfNull(parameterSet);

            return
            [
                new SignatureAlgorithmOption
                {
                    Code = parameterSet.Code,
                    DisplayName = parameterSet.Code
                }
            ];
        }

        public static IReadOnlyList<SignatureAlgorithmOption> GetForParameterSet(
            SlhDsaParameterSetOption parameterSet)
        {
            ArgumentNullException.ThrowIfNull(parameterSet);

            return GetRecommendedForParameterSet(parameterSet);
        }
    }
}
