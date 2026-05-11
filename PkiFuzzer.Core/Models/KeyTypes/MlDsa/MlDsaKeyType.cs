using PkiFuzzer.Core.Constants.Crypto;
using PkiFuzzer.Core.Models.KeyGeneration;
using PkiFuzzer.Core.Models.SignatureAlgorithmPolicies;

namespace PkiFuzzer.Core.Models.KeyTypes.MlDsa
{
    public class MlDsaKeyType : KeyTypeBase
    {
        public override string Code => KeyTypeCodes.MLDSA;

        public override string DisplayName => KeyTypeCodes.MLDSA;

        public IReadOnlyList<MlDsaParameterSetOption> SupportedParameterSets { get; } =
            MlDsaParameterSetCatalog.GetSupportedParameterSets();

        public override KeyGenSpecBase CreateDefaultKeyGenSpec()
        {
            return new MlDsaKeyGenSpec
            {
                ParameterSet = MlDsaParameterSets.MlDsa65
            };
        }

        public override IReadOnlyList<SignatureAlgorithmOption> GetSupportedSignatureAlgorithms(
            KeyGenSpecBase keySpec)
        {
            ArgumentNullException.ThrowIfNull(keySpec);

            if (keySpec is not MlDsaKeyGenSpec mlDsaKeySpec)
            {
                throw new ArgumentException(
                    $"Expected {nameof(MlDsaKeyGenSpec)} for ML-DSA key type.",
                    nameof(keySpec));
            }

            MlDsaParameterSetOption parameterSet =
                MlDsaParameterSetCatalog.GetByCode(mlDsaKeySpec.ParameterSet);

            return MlDsaSignatureAlgorithmPolicy.GetForParameterSet(parameterSet);
        }
    }
}
