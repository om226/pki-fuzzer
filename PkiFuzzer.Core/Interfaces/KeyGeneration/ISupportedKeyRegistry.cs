using PkiFuzzer.Core.Models.KeyTypes;

namespace PkiFuzzer.Core.Interfaces.KeyGeneration
{
    public interface ISupportedKeyRegistry
    {
        List<KeyTypeBase> GetSupportedKeys();
    }
}
