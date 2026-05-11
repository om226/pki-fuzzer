using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Models.Profiles;

namespace PkiFuzzer.Core.Interfaces.Profiles
{
    public interface ICertificateProfileMaterializer
    {
        CertificateBuildRequest Materialize(CertificateProfileDefinition profile);
        void ApplyTo(CertificateProfileDefinition profile, CertificateBuildRequest target);
    }
}