using PkiFuzzer.Core.Models.Issuers;

namespace PkiFuzzer.Core.Interfaces.Issuers
{
    public interface IUploadedCaPkcs12Inspector
    {
        UploadedCaPkcs12InspectionResult Inspect(byte[] content, string? password);
    }
}
