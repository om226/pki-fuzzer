using PkiFuzzer.Core.Models.Profiles;

namespace PkiFuzzer.Web.Api
{
    public sealed class GenerateFromProfileDefinitionApiRequest
    {
        public CertificateProfileDefinition Profile { get; set; } = new();

        public ApiArtifactOutputKind Artifact { get; set; } = ApiArtifactOutputKind.Archive;

        public CertificateGenerationOverridesApiModel? Overrides { get; set; }
    }
}
