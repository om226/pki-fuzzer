using Org.BouncyCastle.Asn1;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    public sealed class IssuerAlternativeNameExtensionValueBuilder : IX509ExtensionValueBuilder
    {
        public bool CanHandle(CertificateExtensionOptionsBase extension)
        {
            return extension is IssuerAlternativeNameExtensionOptions;
        }

        public Asn1Encodable Build(
            CertificateExtensionOptionsBase extension,
            X509ExtensionBuildContext context)
        {
            if (extension is not IssuerAlternativeNameExtensionOptions issuerAlternativeName)
            {
                throw new ArgumentException(
                    $"Expected {nameof(IssuerAlternativeNameExtensionOptions)}.",
                    nameof(extension));
            }

            return GeneralNamesExtensionValueFactory.Create(issuerAlternativeName);
        }
    }
}