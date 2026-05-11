using PkiFuzzer.Core.Models.Profiles;

namespace PkiFuzzer.Core.Interfaces.Profiles
{
    public interface ICertificateProfileValidator
    {
        CertificateProfileValidationResult Validate(CertificateProfileDefinition profile);
    }
}