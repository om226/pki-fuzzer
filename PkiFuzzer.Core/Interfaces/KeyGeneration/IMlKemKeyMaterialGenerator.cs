using Org.BouncyCastle.Crypto;
using PkiFuzzer.Core.Models.KeyGeneration;

namespace PkiFuzzer.Core.Interfaces.KeyGeneration
{
    public interface IMlKemKeyMaterialGenerator
    {
        AsymmetricCipherKeyPair Generate(MlKemKeyGenSpec spec);
    }
}
