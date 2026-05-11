using Org.BouncyCastle.Asn1;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    public sealed class SubjectAlternativeNameExtensionValueBuilder : IX509ExtensionValueBuilder
    {
        public bool CanHandle(CertificateExtensionOptionsBase extension)
        {
            return extension is SubjectAlternativeNameExtensionOptions;
        }

        public Asn1Encodable Build(
            CertificateExtensionOptionsBase extension,
            X509ExtensionBuildContext context)
        {
            if (extension is not SubjectAlternativeNameExtensionOptions subjectAlternativeName)
            {
                throw new ArgumentException(
                    $"Expected {nameof(SubjectAlternativeNameExtensionOptions)}.",
                    nameof(extension));
            }

            return GeneralNamesExtensionValueFactory.Create(subjectAlternativeName);
        }
    }
}