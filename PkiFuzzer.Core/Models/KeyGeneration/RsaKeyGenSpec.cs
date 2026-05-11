using PkiFuzzer.Core.Constants.Crypto;

namespace PkiFuzzer.Core.Models.KeyGeneration
{
    public class RsaKeyGenSpec : KeyGenSpecBase
    {
        public override string KeyTypeCode => KeyTypeCodes.RSA;

        public int KeySize { get; set; }
    }
}
