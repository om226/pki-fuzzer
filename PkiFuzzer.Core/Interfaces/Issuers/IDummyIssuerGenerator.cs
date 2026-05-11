using PkiFuzzer.Core.Models.Issuers;

namespace PkiFuzzer.Core.Interfaces
{
    public interface IDummyIssuerGenerator
    {
        IssuerMaterial GenerateDummyIssuer(string signatureAlgorithm);
    }
}
