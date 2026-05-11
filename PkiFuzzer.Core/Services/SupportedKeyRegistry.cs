using PkiFuzzer.Core.Interfaces.KeyGeneration;
using PkiFuzzer.Core.Models.KeyTypes;
using PkiFuzzer.Core.Models.KeyTypes.Ec;
using PkiFuzzer.Core.Models.KeyTypes.MlDsa;
using PkiFuzzer.Core.Models.KeyTypes.MlKem;
using PkiFuzzer.Core.Models.KeyTypes.Rsa;
using PkiFuzzer.Core.Models.KeyTypes.SlhDsa;

namespace PkiFuzzer.Core.Services
{
    public class SupportedKeyRegistry : ISupportedKeyRegistry
    {
        public List<KeyTypeBase> GetSupportedKeys() =>
        [
            new RsaKeyType(),
            new EcKeyType(),
            new MlDsaKeyType(),
            new SlhDsaKeyType(),
            new MlKemKeyType()
        ];
    }
}
