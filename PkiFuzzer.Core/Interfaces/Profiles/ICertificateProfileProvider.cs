using PkiFuzzer.Core.Models.Profiles;

namespace PkiFuzzer.Core.Interfaces.Profiles
{
    public interface ICertificateProfileProvider
    {
        Task<IReadOnlyList<CertificateProfileDefinition>> GetProfilesAsync(
            CancellationToken cancellationToken = default);

        Task<CertificateProfileDefinition?> GetProfileAsync(
            string profileCode,
            CancellationToken cancellationToken = default);

        Task SaveCustomProfileAsync(
            CertificateProfileDefinition profile,
            CancellationToken cancellationToken = default);
    }
}