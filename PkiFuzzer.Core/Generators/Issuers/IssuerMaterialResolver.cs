using PkiFuzzer.Core.Interfaces;
using PkiFuzzer.Core.Interfaces.Issuers;
using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Models.Issuers;

namespace PkiFuzzer.Core.Generators.Issuers
{
    public class IssuerMaterialResolver(IDummyIssuerGenerator dummyIssuerGenerator,
                                        IUploadedCaPkcs12Loader uploadedCaPkcs12Loader) : IIssuerMaterialResolver
    {
        private const string DefaultSignatureAlgorithm = "SHA256withRSA";

        public IssuerMaterial Resolve(CertificateBuildRequest request)
        {
            return request.CaSigning.IssuerSourceMode switch
            {
                CertificateIssuerSourceMode.DummyIssuer =>
                    dummyIssuerGenerator.GenerateDummyIssuer(
                        request.CertificateSignatureAlgorithm?.Code ?? DefaultSignatureAlgorithm),

                CertificateIssuerSourceMode.UploadedCaPkcs12 =>
                    uploadedCaPkcs12Loader.Load(request.CaSigning.UploadedCaPkcs12Content!, request.CaSigning.UploadedCaPkcs12Password),

                _ => throw new NotSupportedException(
                    $"Unsupported issuer source mode: {request.CaSigning.IssuerSourceMode}")
            };
        }
    }
}
