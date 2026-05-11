using System.Text.Json;
using System.Text.Json.Serialization;
using PkiFuzzer.Core.Interfaces.Profiles;
using PkiFuzzer.Core.Models.Profiles;

namespace PkiFuzzer.Core.Services.Profiles
{
    public sealed class CertificateProfileSerializer : ICertificateProfileSerializer
    {
        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            WriteIndented = true,
            AllowTrailingCommas = true,
            ReadCommentHandling = JsonCommentHandling.Skip,
            Converters =
            {
                new JsonStringEnumConverter(JsonNamingPolicy.CamelCase)
            }
        };

        public CertificateProfileDefinition Deserialize(string json)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(json);

            CertificateProfileDefinition? profile =
                JsonSerializer.Deserialize<CertificateProfileDefinition>(json, JsonOptions);

            return profile
                   ?? throw new InvalidOperationException("The profile JSON did not contain a valid profile definition.");
        }

        public string Serialize(CertificateProfileDefinition profile)
        {
            ArgumentNullException.ThrowIfNull(profile);

            return JsonSerializer.Serialize(profile, JsonOptions);
        }

        public string CreateTemplate()
        {
            CertificateProfileDefinition template = BuiltInCertificateProfiles.CreateTemplateProfile();

            return Serialize(template);
        }
    }
}