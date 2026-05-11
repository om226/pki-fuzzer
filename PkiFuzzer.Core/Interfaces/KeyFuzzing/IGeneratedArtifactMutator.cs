using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Models.Export;

namespace PkiFuzzer.Core.Interfaces.KeyFuzzing
{
    public interface IGeneratedArtifactMutator
    {
        GeneratedArtifactBundle Mutate(GeneratedArtifactBundle bundle,
                                       CertificateBuildRequest request);
    }
}