using PkiFuzzer.Core.Constants.Crypto;

namespace PkiFuzzer.Core.Models.KeyGeneration
{
    public class MlKemKeyGenSpec : KeyGenSpecBase
    {
        public override string KeyTypeCode => KeyTypeCodes.MLKEM;

        public string ParameterSet { get; set; } = MlKemParameterSets.MlKem768;
    }
}
