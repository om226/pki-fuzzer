using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Security;
using PkiFuzzer.Core.Interfaces.KeyGeneration;
using PkiFuzzer.Core.Models.KeyGeneration;

namespace PkiFuzzer.Core.Generators.KeyMaterialGenerators
{
    public class RsaKeyMaterialGenerator : IRsaKeyMaterialGenerator
    {
        public AsymmetricCipherKeyPair Generate(RsaKeyGenSpec spec)
        {
            ArgumentNullException.ThrowIfNull(spec);

            SecureRandom secureRandom = new();
            RsaKeyPairGenerator generator = new();
            generator.Init(new KeyGenerationParameters(secureRandom, spec.KeySize));

            return generator.GenerateKeyPair();
        }
    }
}
