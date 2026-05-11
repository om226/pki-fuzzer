using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Models.Export;

namespace PkiFuzzer.Core.Interfaces.Export
{
    public interface IArtifactsGenerator
    {
        GeneratedArtifactBundle Generate(CertificateBuildRequest request);
    }
}
