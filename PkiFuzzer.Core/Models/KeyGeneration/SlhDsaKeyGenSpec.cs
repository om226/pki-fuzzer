using PkiFuzzer.Core.Constants.Crypto;

namespace PkiFuzzer.Core.Models.KeyGeneration
{
    public class SlhDsaKeyGenSpec : KeyGenSpecBase
    {
        public override string KeyTypeCode => KeyTypeCodes.SLHDSA;

        public string ParameterSet { get; set; } = SlhDsaParameterSets.SlhDsaSha2_128s;
    }
}
