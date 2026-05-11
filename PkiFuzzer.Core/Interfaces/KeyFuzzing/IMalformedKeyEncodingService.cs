using PkiFuzzer.Core.Models.KeyFuzzing;
using PkiFuzzer.Core.Models.KeyTypes;

namespace PkiFuzzer.Core.Interfaces.KeyFuzzing
{
    public interface IMalformedKeyEncodingService
    {
        byte[] MutateSubjectPublicKeyInfo(byte[] subjectPublicKeyInfoDer,
                                          KeyTypeBase keyType,
                                          MalformedSubjectPublicKeyInfoMode mode);
    }
}