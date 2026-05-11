using PkiFuzzer.Core.Constants.Crypto;
using PkiFuzzer.Core.Models.KeyGeneration;
using PkiFuzzer.Core.Models.SignatureAlgorithmPolicies;

namespace PkiFuzzer.Core.Models.KeyTypes.SlhDsa
{
    public sealed class SlhDsaKeyType : KeyTypeBase
    {
        public override string Code => KeyTypeCodes.SLHDSA;

        public override string DisplayName => KeyTypeCodes.SLHDSA;

        public IReadOnlyList<SlhDsaParameterSetOption> SupportedParameterSets { get; } =
            SlhDsaParameterSetCatalog.GetSupportedParameterSets();

        public override KeyGenSpecBase CreateDefaultKeyGenSpec()
        {
            return new SlhDsaKeyGenSpec
            {
                ParameterSet = SlhDsaParameterSets.SlhDsaSha2_128s
            };
        }

        public override IReadOnlyList<SignatureAlgorithmOption> GetSupportedSignatureAlgorithms(
            KeyGenSpecBase keySpec)
        {
            ArgumentNullException.ThrowIfNull(keySpec);

            if (keySpec is not SlhDsaKeyGenSpec slhDsaKeySpec)
            {
                throw new ArgumentException(
                    $"Expected {nameof(SlhDsaKeyGenSpec)} for SLH-DSA key type.",
                    nameof(keySpec));
            }

            SlhDsaParameterSetOption parameterSet =
                SlhDsaParameterSetCatalog.GetByCode(slhDsaKeySpec.ParameterSet);

            return SlhDsaSignatureAlgorithmPolicy.GetForParameterSet(parameterSet);
        }
    }
}
