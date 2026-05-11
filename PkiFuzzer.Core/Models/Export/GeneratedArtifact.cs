namespace PkiFuzzer.Core.Models.Export
{
    public sealed class GeneratedArtifact
    {
        public required string FileName { get; init; }

        public required byte[] Content { get; init; }

        public required string ContentType { get; init; }
    }
}
