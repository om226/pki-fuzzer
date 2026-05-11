using Org.BouncyCastle.Crypto;
using PkiFuzzer.Core.Models.KeyGeneration;
using PkiFuzzer.Core.Models.KeyTypes;

namespace PkiFuzzer.Core.Interfaces.KeyGeneration
{
    public interface IKeyMaterialGenerator
    {
        bool CanHandle(KeyTypeBase keyType, KeyGenSpecBase keyGenSpec);

        AsymmetricCipherKeyPair Generate(KeyGenSpecBase keyGenSpec);
    }
}
