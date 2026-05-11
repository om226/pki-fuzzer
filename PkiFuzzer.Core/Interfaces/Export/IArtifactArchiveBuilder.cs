using PkiFuzzer.Core.Models.Export;

namespace PkiFuzzer.Core.Interfaces.Archives
{
    public interface IArtifactArchiveBuilder
    {
        GeneratedArchiveResult Build(GeneratedArtifactBundle bundle);
    }
}
