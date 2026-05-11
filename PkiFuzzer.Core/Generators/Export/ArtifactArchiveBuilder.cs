using PkiFuzzer.Core.Interfaces.Archives;
using PkiFuzzer.Core.Models.Export;
using System.IO.Compression;

namespace PkiFuzzer.Core.Generators.Export
{
    public class ArtifactArchiveBuilder : IArtifactArchiveBuilder
    {
        public GeneratedArchiveResult Build(GeneratedArtifactBundle bundle)
        {
            using MemoryStream output = new();

            using (ZipArchive archive = new(output, ZipArchiveMode.Create, true))
            {
                foreach (GeneratedArtifact artifact in bundle.Artifacts)
                {
                    if (artifact.Content == null || artifact.Content.Length == 0)
                    {
                        continue;
                    }

                    ZipArchiveEntry entry = archive.CreateEntry(artifact.FileName, CompressionLevel.Optimal);

                    using Stream entryStream = entry.Open();
                    entryStream.Write(artifact.Content, 0, artifact.Content.Length);
                }
            }

            return new GeneratedArchiveResult
            {
                FileName = bundle.ArchiveFileName,
                Content = output.ToArray(),
                ContentType = "application/zip"
            };
        }
    }
}
