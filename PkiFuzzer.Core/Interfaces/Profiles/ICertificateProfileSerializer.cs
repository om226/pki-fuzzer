using PkiFuzzer.Core.Models.Profiles;

namespace PkiFuzzer.Core.Interfaces.Profiles
{
    public interface ICertificateProfileSerializer
    {
        CertificateProfileDefinition Deserialize(string json);
        string Serialize(CertificateProfileDefinition profile);
        string CreateTemplate();
    }
}