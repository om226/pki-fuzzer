using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using PkiFuzzer.Core.Constants.Crypto;
using PkiFuzzer.Core.Interfaces.KeyGeneration;
using PkiFuzzer.Core.Models.KeyGeneration;

namespace PkiFuzzer.Core.Generators.KeyGeneration
{
    public class SlhDsaKeyMaterialGenerator : ISlhDsaKeyMaterialGenerator
    {
        public AsymmetricCipherKeyPair Generate(SlhDsaKeyGenSpec spec)
        {
            ArgumentNullException.ThrowIfNull(spec);

            if (string.IsNullOrWhiteSpace(spec.ParameterSet))
            {
                throw new ArgumentException(
                    "SLH-DSA parameter set must be provided.",
                    nameof(spec));
            }

            SlhDsaParameters parameters = ResolveParameters(spec.ParameterSet);

            SlhDsaKeyPairGenerator keyGen = new();
            keyGen.Init(new SlhDsaKeyGenerationParameters(
                new SecureRandom(),
                parameters));

            return keyGen.GenerateKeyPair();
        }

        private static SlhDsaParameters ResolveParameters(string parameterSet)
        {
            return parameterSet switch
            {
                SlhDsaParameterSets.SlhDsaSha2_128s => SlhDsaParameters.slh_dsa_sha2_128s,
                SlhDsaParameterSets.SlhDsaSha2_128f => SlhDsaParameters.slh_dsa_sha2_128f,
                SlhDsaParameterSets.SlhDsaSha2_192s => SlhDsaParameters.slh_dsa_sha2_192s,
                SlhDsaParameterSets.SlhDsaSha2_192f => SlhDsaParameters.slh_dsa_sha2_192f,
                SlhDsaParameterSets.SlhDsaSha2_256s => SlhDsaParameters.slh_dsa_sha2_256s,
                SlhDsaParameterSets.SlhDsaSha2_256f => SlhDsaParameters.slh_dsa_sha2_256f,
                                  
                SlhDsaParameterSets.SlhDsaShake_128s => SlhDsaParameters.slh_dsa_shake_128s,
                SlhDsaParameterSets.SlhDsaShake_128f => SlhDsaParameters.slh_dsa_shake_128f,
                SlhDsaParameterSets.SlhDsaShake_192s => SlhDsaParameters.slh_dsa_shake_192s,
                SlhDsaParameterSets.SlhDsaShake_192f => SlhDsaParameters.slh_dsa_shake_192f,
                SlhDsaParameterSets.SlhDsaShake_256s => SlhDsaParameters.slh_dsa_shake_256s,
                SlhDsaParameterSets.SlhDsaShake_256f => SlhDsaParameters.slh_dsa_shake_256f,

                _ => throw new InvalidOperationException(
                    $"Unsupported SLH-DSA parameter set '{parameterSet}'.")
            };
        }
    }
}
