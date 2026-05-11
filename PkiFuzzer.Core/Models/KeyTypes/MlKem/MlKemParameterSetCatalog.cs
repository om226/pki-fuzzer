using PkiFuzzer.Core.Constants.Crypto;

namespace PkiFuzzer.Core.Models.KeyTypes.MlKem
{
    public static class MlKemParameterSetCatalog
    {
        private static readonly IReadOnlyList<MlKemParameterSetOption> ParameterSets =
        [
            new()
            {
                Code = MlKemParameterSets.MlKem512,
                NistSecurityCategory = 1
            },
            new()
            {
                Code = MlKemParameterSets.MlKem768,
                NistSecurityCategory = 3
            },
            new()
            {
                Code = MlKemParameterSets.MlKem1024,
                NistSecurityCategory = 5
            }
        ];

        public static IReadOnlyList<MlKemParameterSetOption> GetSupportedParameterSets()
        {
            return ParameterSets;
        }

        public static MlKemParameterSetOption GetByCode(string code)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(code);

            MlKemParameterSetOption? parameterSet = ParameterSets
                .FirstOrDefault(x => string.Equals(x.Code, code, StringComparison.OrdinalIgnoreCase));

            return parameterSet ?? throw new ArgumentOutOfRangeException(
                nameof(code),
                code,
                $"Unsupported ML-KEM parameter set '{code}'.");
        }
    }
}
