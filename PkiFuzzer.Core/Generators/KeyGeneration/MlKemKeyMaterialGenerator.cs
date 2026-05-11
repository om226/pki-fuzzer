using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using PkiFuzzer.Core.Constants.Crypto;
using PkiFuzzer.Core.Interfaces.KeyGeneration;
using PkiFuzzer.Core.Models.KeyGeneration;

namespace PkiFuzzer.Core.Generators.KeyGeneration
{
    public sealed class MlKemKeyMaterialGenerator : IMlKemKeyMaterialGenerator
    {
        public AsymmetricCipherKeyPair Generate(MlKemKeyGenSpec spec)
        {
            ArgumentNullException.ThrowIfNull(spec);

            if (string.IsNullOrWhiteSpace(spec.ParameterSet))
            {
                throw new ArgumentException(
                    "ML-KEM parameter set must be provided.",
                    nameof(spec));
            }

            MLKemParameters parameters = ResolveParameters(spec.ParameterSet);

            MLKemKeyPairGenerator keyPairGenerator = new();

            keyPairGenerator.Init(new MLKemKeyGenerationParameters(
                new SecureRandom(),
                parameters));

            return keyPairGenerator.GenerateKeyPair();
        }

        private static MLKemParameters ResolveParameters(string parameterSet)
        {
            return parameterSet switch
            {
                MlKemParameterSets.MlKem512 => MLKemParameters.ml_kem_512,
                MlKemParameterSets.MlKem768 => MLKemParameters.ml_kem_768,
                MlKemParameterSets.MlKem1024 => MLKemParameters.ml_kem_1024,

                _ => throw new ArgumentOutOfRangeException(
                    nameof(parameterSet),
                    parameterSet,
                    $"Unsupported ML-KEM parameter set '{parameterSet}'.")
            };
        }
    }
}
