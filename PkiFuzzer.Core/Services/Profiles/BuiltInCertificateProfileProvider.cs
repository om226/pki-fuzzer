using System.Text;
using Microsoft.Extensions.Options;
using PkiFuzzer.Core.Interfaces.Profiles;
using PkiFuzzer.Core.Models.Profiles;

namespace PkiFuzzer.Core.Services.Profiles
{
    public sealed class FileSystemCertificateProfileProvider(ICertificateProfileSerializer serializer,
                                                             ICertificateProfileValidator validator,
                                                             IOptions<CertificateProfileStorageOptions> options) : ICertificateProfileProvider
    {
        private static readonly SemaphoreSlim SyncLock = new(1, 1);
        private readonly CertificateProfileStorageOptions options = options.Value;
        private readonly IReadOnlyList<CertificateProfileDefinition> builtInProfiles = BuiltInCertificateProfiles.CreateAll();

        public async Task<IReadOnlyList<CertificateProfileDefinition>> GetProfilesAsync(
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();

            List<CertificateProfileDefinition> profiles = [.. builtInProfiles];

            foreach (CertificateProfileDefinition customProfile in await LoadCustomProfilesAsync(cancellationToken))
            {
                int existingIndex = profiles.FindIndex(profile =>
                    string.Equals(profile.ProfileCode, customProfile.ProfileCode, StringComparison.OrdinalIgnoreCase));

                if (existingIndex >= 0)
                {
                    profiles[existingIndex] = customProfile;
                }
                else
                {
                    profiles.Add(customProfile);
                }
            }

            return [.. profiles
                .OrderBy(profile => profile.Category, StringComparer.OrdinalIgnoreCase)
                .ThenBy(profile => profile.DisplayName, StringComparer.OrdinalIgnoreCase)];
        }

        public async Task<CertificateProfileDefinition?> GetProfileAsync(
            string profileCode,
            CancellationToken cancellationToken = default)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(profileCode);

            IReadOnlyList<CertificateProfileDefinition> profiles = await GetProfilesAsync(cancellationToken);

            return profiles.FirstOrDefault(profile =>
                string.Equals(profile.ProfileCode, profileCode, StringComparison.OrdinalIgnoreCase));
        }

        public async Task SaveCustomProfileAsync(
            CertificateProfileDefinition profile,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(profile);
            cancellationToken.ThrowIfCancellationRequested();

            CertificateProfileValidationResult validationResult = validator.Validate(profile);

            if (!validationResult.IsValid)
            {
                string message = string.Join(Environment.NewLine, validationResult.Errors);
                throw new InvalidOperationException($"The profile is invalid:{Environment.NewLine}{message}");
            }

            EnsureStorageDirectoryExists();

            string filePath = GetProfileFilePath(profile.ProfileCode);
            string tempFilePath = $"{filePath}.tmp";

            string json = serializer.Serialize(profile);

            await SyncLock.WaitAsync(cancellationToken);

            try
            {
                await File.WriteAllTextAsync(tempFilePath, json, Encoding.UTF8, cancellationToken);
                File.Move(tempFilePath, filePath, overwrite: true);
            }
            finally
            {
                if (File.Exists(tempFilePath))
                {
                    File.Delete(tempFilePath);
                }

                SyncLock.Release();
            }
        }

        private async Task<IReadOnlyList<CertificateProfileDefinition>> LoadCustomProfilesAsync(
            CancellationToken cancellationToken)
        {
            if (!Directory.Exists(options.StorageDirectory))
            {
                return [];
            }

            List<CertificateProfileDefinition> profiles = [];

            foreach (string filePath in Directory.EnumerateFiles(options.StorageDirectory, "*.json"))
            {
                cancellationToken.ThrowIfCancellationRequested();

                string json = await File.ReadAllTextAsync(filePath, Encoding.UTF8, cancellationToken);
                CertificateProfileDefinition profile = serializer.Deserialize(json);

                CertificateProfileValidationResult validationResult = validator.Validate(profile);

                if (!validationResult.IsValid)
                {
                    continue;
                }

                profiles.Add(profile);
            }

            return profiles;
        }

        private void EnsureStorageDirectoryExists()
        {
            Directory.CreateDirectory(options.StorageDirectory);
        }

        private string GetProfileFilePath(string profileCode)
        {
            string safeFileName = CreateSafeFileName(profileCode);
            return Path.Combine(options.StorageDirectory, $"{safeFileName}.json");
        }

        private static string CreateSafeFileName(string value)
        {
            char[] invalidCharacters = Path.GetInvalidFileNameChars();

            string sanitized = new([.. value.Select(character => invalidCharacters.Contains(character) ? '-' : character)]);

            sanitized = sanitized.Trim();

            if (string.IsNullOrWhiteSpace(sanitized))
            {
                throw new InvalidOperationException("The profile code cannot be used as a file name.");
            }

            return sanitized;
        }
    }
}