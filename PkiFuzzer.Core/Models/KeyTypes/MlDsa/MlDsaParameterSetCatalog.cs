using PkiFuzzer.Core.Constants.Crypto;

namespace PkiFuzzer.Core.Models.KeyTypes.MlDsa
{
    public static class MlDsaParameterSetCatalog
    {
        private static readonly IReadOnlyList<MlDsaParameterSetOption> ParameterSets =
        [
            new()
            {
                Code = MlDsaParameterSets.MlDsa44,
                NistSecurityCategory = 2,
                Description = "ML-DSA parameter set targeting NIST security category 2."
            },
            new()
            {
                Code = MlDsaParameterSets.MlDsa65,
                NistSecurityCategory = 3,
                Description = "ML-DSA parameter set targeting NIST security category 3."
            },
            new()
            {
                Code = MlDsaParameterSets.MlDsa87,
                NistSecurityCategory = 5,
                Description = "ML-DSA parameter set targeting NIST security category 5."
            }
        ];

        public static IReadOnlyList<MlDsaParameterSetOption> GetSupportedParameterSets()
        {
            return ParameterSets;
        }

        public static MlDsaParameterSetOption GetByCode(string code)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(code);

            MlDsaParameterSetOption? parameterSet = ParameterSets
                .FirstOrDefault(x => string.Equals(x.Code, code, StringComparison.OrdinalIgnoreCase));

            return parameterSet ?? throw new ArgumentException(
                    $"Unsupported ML-DSA parameter set: {code}.",
                    nameof(code));
        }
    }
}
