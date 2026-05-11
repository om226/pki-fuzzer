using PkiFuzzer.Core.Constants.Crypto;
using PkiFuzzer.Core.Models.KeyTypes.Ec;

namespace PkiFuzzer.Core.Models.KeyGeneration
{
    public sealed class EcKeyGenSpec : KeyGenSpecBase
    {
        public override string KeyTypeCode => KeyTypeCodes.EC;

        public string NamedCurve { get; set; } = EcCurveNames.Secp256r1;

        public EcParameterEncoding ParameterEncoding { get; set; } = EcParameterEncoding.NamedCurve;

    }
}
