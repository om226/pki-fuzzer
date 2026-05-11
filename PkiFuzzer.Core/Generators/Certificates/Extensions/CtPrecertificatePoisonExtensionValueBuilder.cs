using Org.BouncyCastle.Asn1;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    public sealed class CtPrecertificatePoisonExtensionValueBuilder : IX509ExtensionValueBuilder
    {
        public bool CanHandle(CertificateExtensionOptionsBase extension)
        {
            return extension is CtPrecertificatePoisonExtensionOptions;
        }

        public Asn1Encodable Build(
            CertificateExtensionOptionsBase extension,
            X509ExtensionBuildContext context)
        {
            if (extension is not CtPrecertificatePoisonExtensionOptions poison)
            {
                throw new ArgumentException(
                    $"Expected {nameof(CtPrecertificatePoisonExtensionOptions)}.",
                    nameof(extension));
            }

            if (poison.UseMalformedEmptySequenceValue)
            {
                return DerSequence.Empty;
            }

            if (poison.UseMalformedUtf8StringValue)
            {
                return new DerUtf8String(poison.MalformedUtf8StringValue ?? string.Empty);
            }

            return DerNull.Instance;
        }
    }
}