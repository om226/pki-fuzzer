using Org.BouncyCastle.Crypto;
using PkiFuzzer.Core.Models.KeyGeneration;

namespace PkiFuzzer.Core.Interfaces.KeyGeneration
{
    public interface IMlDsaKeyMaterialGenerator
    {
        AsymmetricCipherKeyPair Generate(MlDsaKeyGenSpec spec);
    }
}
