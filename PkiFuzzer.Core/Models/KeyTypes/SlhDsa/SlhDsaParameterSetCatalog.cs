using PkiFuzzer.Core.Constants.Crypto;

namespace PkiFuzzer.Core.Models.KeyTypes.SlhDsa
{
    public static class SlhDsaParameterSetCatalog
    {
        private static readonly IReadOnlyList<SlhDsaParameterSetOption> ParameterSets =
        [
            new()
            {
                Code = SlhDsaParameterSets.SlhDsaSha2_128s,
                NistSecurityCategory = 1,
                HashFamily = CryptoTags.Sha2Tag,
                Variant = "s"
            },
            new()
            {
                Code = SlhDsaParameterSets.SlhDsaSha2_128f,
                NistSecurityCategory = 1,
                HashFamily = CryptoTags.Sha2Tag,
                Variant = "f"
            },
            new()
            {
                Code = SlhDsaParameterSets.SlhDsaSha2_192s,
                NistSecurityCategory = 3,
                HashFamily = CryptoTags.Sha2Tag,
                Variant = "s"
            },
            new()
            {
                Code = SlhDsaParameterSets.SlhDsaSha2_192f,
                NistSecurityCategory = 3,
                HashFamily = CryptoTags.Sha2Tag,
                Variant = "f"
            },
            new()
            {
                Code = SlhDsaParameterSets.SlhDsaSha2_256s,
                NistSecurityCategory = 5,
                HashFamily = CryptoTags.Sha2Tag,
                Variant = "s"
            },
            new()
            {
                Code = SlhDsaParameterSets.SlhDsaSha2_256f,
                NistSecurityCategory = 5,
                HashFamily = CryptoTags.Sha2Tag,
                Variant = "f"
            },
            new()
            {
                Code = SlhDsaParameterSets.SlhDsaShake_128s,
                NistSecurityCategory = 1,
                HashFamily = CryptoTags.ShakeTag,
                Variant = "s"
            },
            new()
            {
                Code = SlhDsaParameterSets.SlhDsaShake_128f,
                NistSecurityCategory = 1,
                HashFamily = CryptoTags.ShakeTag,
                Variant = "f"
            },
            new()
            {
                Code = SlhDsaParameterSets.SlhDsaShake_192s,
                NistSecurityCategory = 3,
                HashFamily = CryptoTags.ShakeTag,
                Variant = "s"
            },
            new()
            {
                Code = SlhDsaParameterSets.SlhDsaShake_192f,
                NistSecurityCategory = 3,
                HashFamily = CryptoTags.ShakeTag,
                Variant = "f"
            },
            new()
            {
                Code = SlhDsaParameterSets.SlhDsaShake_256s,
                NistSecurityCategory = 5,
                HashFamily = CryptoTags.ShakeTag,
                Variant = "s"
            },
            new()
            {
                Code = SlhDsaParameterSets.SlhDsaShake_256f,
                NistSecurityCategory = 5,
                HashFamily = CryptoTags.ShakeTag,
                Variant = "f"
            }
        ];

        public static IReadOnlyList<SlhDsaParameterSetOption> GetSupportedParameterSets()
        {
            return ParameterSets;
        }

        public static SlhDsaParameterSetOption GetByCode(string code)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(code);

            SlhDsaParameterSetOption? parameterSet = ParameterSets
                .FirstOrDefault(x => string.Equals(x.Code, code, StringComparison.OrdinalIgnoreCase));

            return parameterSet ?? throw new ArgumentOutOfRangeException(
                nameof(code),
                code,
                $"Unsupported SLH-DSA parameter set '{code}'.");
        }
    }
}
