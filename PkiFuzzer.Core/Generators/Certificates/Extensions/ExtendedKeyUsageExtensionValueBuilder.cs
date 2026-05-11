using Org.BouncyCastle.Asn1;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    public sealed class ExtendedKeyUsageExtensionValueBuilder : IX509ExtensionValueBuilder
    {
        public Asn1Encodable Build(CertificateExtensionOptionsBase extension, X509ExtensionBuildContext context)
        {
            if (extension is not ExtendedKeyUsageExtensionOptions extendedKeyUsage)
            {
                throw new ArgumentException(
                    $"Expected {nameof(ExtendedKeyUsageExtensionOptions)}.",
                    nameof(extension));
            }

            ArgumentNullException.ThrowIfNull(extension);

            Asn1EncodableVector vector = [];

            for (int i = 0; i < extendedKeyUsage.Usages.Count; i++)
            {
                ExtendedKeyUsageEntry usage = extendedKeyUsage.Usages[i];
                ArgumentException.ThrowIfNullOrWhiteSpace(usage.Oid);

                vector.Add(new DerObjectIdentifier(usage.Oid));
            }

            return new DerSequence(vector);
        }

        public bool CanHandle(CertificateExtensionOptionsBase extension)
        {
            return extension is ExtendedKeyUsageExtensionOptions;
        }
    }
}
