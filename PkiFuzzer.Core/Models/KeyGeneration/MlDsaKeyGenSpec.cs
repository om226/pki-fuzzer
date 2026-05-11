using PkiFuzzer.Core.Constants.Crypto;

namespace PkiFuzzer.Core.Models.KeyGeneration
{
    public sealed class MlDsaKeyGenSpec : KeyGenSpecBase
    {
        public override string KeyTypeCode => KeyTypeCodes.MLDSA;
        public string ParameterSet { get; set; } = MlDsaParameterSets.MlDsa65;
    }
}
