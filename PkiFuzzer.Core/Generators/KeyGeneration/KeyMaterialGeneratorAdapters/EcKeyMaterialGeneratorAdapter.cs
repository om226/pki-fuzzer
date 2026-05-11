using Org.BouncyCastle.Crypto;
using PkiFuzzer.Core.Interfaces.KeyGeneration;
using PkiFuzzer.Core.Models.KeyGeneration;
using PkiFuzzer.Core.Models.KeyTypes;
using PkiFuzzer.Core.Models.KeyTypes.Ec;

namespace PkiFuzzer.Core.Generators.KeyGeneration.KeyMaterialGeneratorAdapters
{
    public class EcKeyMaterialGeneratorAdapter(IEcKeyMaterialGenerator ecKeyMaterialGenerator) : IKeyMaterialGenerator
    {
        public bool CanHandle(KeyTypeBase keyType, KeyGenSpecBase keyGenSpec)
            => keyType is EcKeyType && keyGenSpec is EcKeyGenSpec;

        public AsymmetricCipherKeyPair Generate(KeyGenSpecBase keyGenSpec)
        {
            if (keyGenSpec is not EcKeyGenSpec ecKeyGenSpec)
            {
                throw new InvalidOperationException("Expected EcKeyGenSpec.");
            }

            return ecKeyMaterialGenerator.Generate(ecKeyGenSpec);
        }
    }
}
