using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Models.Issuers;

namespace PkiFuzzer.Core.Interfaces
{
    public interface IIssuerMaterialResolver
    {
        IssuerMaterial Resolve(CertificateBuildRequest request);
    }
}
