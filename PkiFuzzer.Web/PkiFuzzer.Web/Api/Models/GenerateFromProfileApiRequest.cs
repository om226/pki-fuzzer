namespace PkiFuzzer.Web.Api.Models
{
    public sealed class GenerateFromProfileApiRequest
    {
        public string ProfileCode { get; set; } = string.Empty;

        public ApiArtifactOutputKind Artifact { get; set; } = ApiArtifactOutputKind.Archive;

        public CertificateGenerationOverridesApiModel? Overrides { get; set; }
    }
}
