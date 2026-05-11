using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using PkiFuzzer.Core.Constants.Crypto;
using PkiFuzzer.Core.Interfaces.KeyGeneration;
using PkiFuzzer.Core.Models.KeyGeneration;

namespace PkiFuzzer.Core.Generators.KeyMaterialGenerators
{
    public sealed class MlDsaKeyMaterialGenerator : IMlDsaKeyMaterialGenerator
    {
        public AsymmetricCipherKeyPair Generate(MlDsaKeyGenSpec spec)
        {
            ArgumentNullException.ThrowIfNull(spec);

            if (string.IsNullOrWhiteSpace(spec.ParameterSet))
            {
                throw new ArgumentException(
                    "ML-DSA parameter set must be provided.",
                    nameof(spec));
            }

            MLDsaParameters parameters = ResolveParameters(spec.ParameterSet);

            MLDsaKeyPairGenerator keyGen = new();
            keyGen.Init(new MLDsaKeyGenerationParameters(
                new SecureRandom(),
                parameters));

            return keyGen.GenerateKeyPair();
        }

        private static MLDsaParameters ResolveParameters(string parameterSet)
        {
            return parameterSet switch
            {
                MlDsaParameterSets.MlDsa44 => MLDsaParameters.ml_dsa_44,
                MlDsaParameterSets.MlDsa65 => MLDsaParameters.ml_dsa_65,
                MlDsaParameterSets.MlDsa87 => MLDsaParameters.ml_dsa_87,

                _ => throw new InvalidOperationException(
                    $"Unsupported ML-DSA parameter set '{parameterSet}'.")
            };
        }
    }
}
