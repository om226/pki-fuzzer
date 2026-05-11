using Org.BouncyCastle.Crypto;
using PkiFuzzer.Core.Interfaces.KeyGeneration;
using PkiFuzzer.Core.Models.KeyGeneration;
using PkiFuzzer.Core.Models.KeyTypes;
using PkiFuzzer.Core.Models.KeyTypes.MlKem;

namespace PkiFuzzer.Core.Generators.KeyGeneration.KeyMaterialGeneratorAdapters
{
    public sealed class MlKemKeyMaterialGeneratorAdapter(
        IMlKemKeyMaterialGenerator mlKemKeyMaterialGenerator) : IKeyMaterialGenerator
    {
        public bool CanHandle(KeyTypeBase keyType, KeyGenSpecBase keyGenSpec)
            => keyType is MlKemKeyType && keyGenSpec is MlKemKeyGenSpec;

        public AsymmetricCipherKeyPair Generate(KeyGenSpecBase keyGenSpec)
        {
            if (keyGenSpec is not MlKemKeyGenSpec mlKemKeyGenSpec)
            {
                throw new InvalidOperationException("Expected MlKemKeyGenSpec.");
            }

            return mlKemKeyMaterialGenerator.Generate(mlKemKeyGenSpec);
        }
    }
}
