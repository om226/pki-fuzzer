using Org.BouncyCastle.Crypto;
using PkiFuzzer.Core.Interfaces.KeyGeneration;
using PkiFuzzer.Core.Models.KeyGeneration;
using PkiFuzzer.Core.Models.KeyTypes;
using PkiFuzzer.Core.Models.KeyTypes.MlDsa;

namespace PkiFuzzer.Core.Generators.KeyGeneration.KeyMaterialGeneratorAdapters
{
    public sealed class MlDsaKeyMaterialGeneratorAdapter(
        IMlDsaKeyMaterialGenerator mlDsaKeyMaterialGenerator) : IKeyMaterialGenerator
    {
        public bool CanHandle(KeyTypeBase keyType, KeyGenSpecBase keyGenSpec)
            => keyType is MlDsaKeyType && keyGenSpec is MlDsaKeyGenSpec;

        public AsymmetricCipherKeyPair Generate(KeyGenSpecBase keyGenSpec)
        {
            if (keyGenSpec is not MlDsaKeyGenSpec mlDsaKeyGenSpec)
            {
                throw new InvalidOperationException("Expected MlDsaKeyGenSpec.");
            }

            return mlDsaKeyMaterialGenerator.Generate(mlDsaKeyGenSpec);
        }
    }
}
