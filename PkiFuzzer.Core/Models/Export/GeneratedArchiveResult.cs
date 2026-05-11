namespace PkiFuzzer.Core.Models.Export
{
    public sealed class GeneratedArchiveResult
    {
        public required string FileName { get; init; }
        public required byte[] Content { get; init; }

        public string ContentType { get; init; } = "application/zip";
    }
}
