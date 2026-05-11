namespace PkiFuzzer.Core.Models.Export
{
    public sealed class GeneratedArtifactBundle
    {
        public required string ArchiveFileName { get; init; }

        public required IReadOnlyList<GeneratedArtifact> Artifacts { get; init; }
    }
}
