using Org.BouncyCastle.Crypto;
using PkiFuzzer.Core.Interfaces.KeyGeneration;
using PkiFuzzer.Core.Models.KeyGeneration;
using PkiFuzzer.Core.Models.KeyTypes;
using PkiFuzzer.Core.Models.KeyTypes.Rsa;

namespace PkiFuzzer.Core.Generators.KeyGeneration.KeyMaterialGeneratorAdapters
{
    public class RsaKeyMaterialGeneratorAdapter(IRsaKeyMaterialGenerator rsaKeyMaterialGenerator)
        : IKeyMaterialGenerator
    {
        public bool CanHandle(KeyTypeBase keyType, KeyGenSpecBase keyGenSpec)
            => keyType is RsaKeyType && keyGenSpec is RsaKeyGenSpec;

        public AsymmetricCipherKeyPair Generate(KeyGenSpecBase keyGenSpec)
        {
            if (keyGenSpec is not RsaKeyGenSpec rsaKeyGenSpec)
            {
                throw new InvalidOperationException("Expected RsaKeyGenSpec.");
            }

            return rsaKeyMaterialGenerator.Generate(rsaKeyGenSpec);
        }
    }
}
