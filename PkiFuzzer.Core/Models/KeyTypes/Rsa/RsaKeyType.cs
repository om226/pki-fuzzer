using PkiFuzzer.Core.Constants.Crypto;
using PkiFuzzer.Core.Models.KeyGeneration;
using PkiFuzzer.Core.Models.SignatureAlgorithmPolicies;

namespace PkiFuzzer.Core.Models.KeyTypes.Rsa
{
    public sealed class RsaKeyType : KeyTypeBase
    {
        public override string Code => KeyTypeCodes.RSA;

        public override string DisplayName => KeyTypeCodes.RSA;

        public IReadOnlyList<int> StandardSizes { get; } = [1024, 2048, 3072, 4096];

        public bool IncludeLegacyAlgorithms { get; init; } = true;

        public override KeyGenSpecBase CreateDefaultKeyGenSpec()
        {
            return new RsaKeyGenSpec
            {
                KeySize = 2048
            };
        }

        public override IReadOnlyList<SignatureAlgorithmOption> GetSupportedSignatureAlgorithms(KeyGenSpecBase keySpec)
        {
            return RsaSignatureAlgorithmPolicy.GetAll(IncludeLegacyAlgorithms);
        }
    }
}
