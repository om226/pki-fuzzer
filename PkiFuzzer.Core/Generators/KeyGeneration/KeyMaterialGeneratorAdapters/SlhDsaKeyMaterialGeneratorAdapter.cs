using Org.BouncyCastle.Crypto;
using PkiFuzzer.Core.Interfaces.KeyGeneration;
using PkiFuzzer.Core.Models.KeyGeneration;
using PkiFuzzer.Core.Models.KeyTypes;
using PkiFuzzer.Core.Models.KeyTypes.SlhDsa;

namespace PkiFuzzer.Core.Generators.KeyGeneration.KeyMaterialGeneratorAdapters
{
    public class SlhDsaKeyMaterialGeneratorAdapter(ISlhDsaKeyMaterialGenerator slhDsaKeyMaterialGenerator) : IKeyMaterialGenerator
    {
        public bool CanHandle(KeyTypeBase keyType, KeyGenSpecBase keyGenSpec)
            => keyType is SlhDsaKeyType && keyGenSpec is SlhDsaKeyGenSpec;

        public AsymmetricCipherKeyPair Generate(KeyGenSpecBase keyGenSpec)
        {
            if (keyGenSpec is not SlhDsaKeyGenSpec slhDsaKeyGenSpec)
            {
                throw new InvalidOperationException("Expected SlhDsaKeyGenSpec.");
            }

            return slhDsaKeyMaterialGenerator.Generate(slhDsaKeyGenSpec);
        }
    }
}
