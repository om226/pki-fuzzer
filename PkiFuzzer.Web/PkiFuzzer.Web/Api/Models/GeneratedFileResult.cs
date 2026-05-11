namespace PkiFuzzer.Web.Api.Models
{
    public sealed class GeneratedFileResult
    {
        public required string FileName { get; init; }

        public required byte[] Content { get; init; }

        public required string ContentType { get; init; }
    }
}
