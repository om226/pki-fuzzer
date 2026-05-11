using PkiFuzzer.Core.Constants.Crypto;
using PkiFuzzer.Core.Models.KeyGeneration;

namespace PkiFuzzer.Core.Models.KeyTypes.MlKem
{
    public sealed class MlKemKeyType : KeyTypeBase
    {
        public override string Code => KeyTypeCodes.MLKEM;

        public override string DisplayName => KeyTypeCodes.MLKEM;

        public override bool SupportsSigning => false;
        public override bool SupportsCsrGeneration => false;

        public IReadOnlyList<MlKemParameterSetOption> SupportedParameterSets { get; } =
            MlKemParameterSetCatalog.GetSupportedParameterSets();

        public override KeyGenSpecBase CreateDefaultKeyGenSpec()
        {
            return new MlKemKeyGenSpec
            {
                ParameterSet = MlKemParameterSets.MlKem768
            };
        }

        public override IReadOnlyList<SignatureAlgorithmOption> GetSupportedSignatureAlgorithms(
            KeyGenSpecBase keySpec)
        {
            ArgumentNullException.ThrowIfNull(keySpec);

            if (keySpec is not MlKemKeyGenSpec)
            {
                throw new ArgumentException(
                    $"Expected {nameof(MlKemKeyGenSpec)} for ML-KEM key type.",
                    nameof(keySpec));
            }

            return [];
        }
    }
}
