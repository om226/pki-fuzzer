using PkiFuzzer.Core.Constants.Crypto;
using PkiFuzzer.Core.Models.KeyGeneration;
using PkiFuzzer.Core.Models.SignatureAlgorithmPolicies;

namespace PkiFuzzer.Core.Models.KeyTypes.Ec
{
    public sealed class EcKeyType : KeyTypeBase
    {
        public override string Code => KeyTypeCodes.EC;

        public override string DisplayName => KeyTypeCodes.EC;

        public bool IncludeLegacyAlgorithms { get; init; } = true;

        public bool IncludeBrainpoolCurves { get; init; } = true;

        public bool IncludeExtendedSha2Algorithms { get; init; } = true;

        public IReadOnlyList<EcCurveOption> SupportedCurves =>
            EcCurveCatalog.GetSupportedCurves(IncludeBrainpoolCurves);

        public override KeyGenSpecBase CreateDefaultKeyGenSpec()
        {
            return new EcKeyGenSpec
            {
                NamedCurve = EcCurveCodes.Secp256r1
            };
        }

        public override IReadOnlyList<SignatureAlgorithmOption> GetSupportedSignatureAlgorithms(KeyGenSpecBase keySpec)
        {
            ArgumentNullException.ThrowIfNull(keySpec);

            if (keySpec is not EcKeyGenSpec ecKeySpec)
            {
                throw new ArgumentException(
                    $"Expected {nameof(EcKeyGenSpec)} for EC key type.",
                    nameof(keySpec));
            }

            EcCurveOption curve = EcCurveCatalog.GetByCode(ecKeySpec.NamedCurve);

            return EcSignatureAlgorithmPolicy.GetForCurve(
                curve,
                IncludeLegacyAlgorithms,
                IncludeExtendedSha2Algorithms);
        }
    }
}
