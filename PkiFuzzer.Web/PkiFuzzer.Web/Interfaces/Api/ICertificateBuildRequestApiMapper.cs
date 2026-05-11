using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Web.Api;

namespace PkiFuzzer.Web.Interfaces.Api
{
    public interface ICertificateBuildRequestApiMapper
    {
        void ApplyOverrides(
            CertificateBuildRequest request,
            CertificateGenerationOverridesApiModel? overrides);
    }
}
