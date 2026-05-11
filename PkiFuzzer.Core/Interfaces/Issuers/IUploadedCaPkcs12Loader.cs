using PkiFuzzer.Core.Models.Issuers;

namespace PkiFuzzer.Core.Interfaces.Issuers
{
    public interface IUploadedCaPkcs12Loader
    {
        IssuerMaterial Load(byte[] content, string? password);
    }
}
