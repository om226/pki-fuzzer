using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    public sealed class KeyUsageExtensionValueBuilder : IX509ExtensionValueBuilder
    {
        public Asn1Encodable Build(CertificateExtensionOptionsBase extension, X509ExtensionBuildContext context)
        {
            if (extension is not KeyUsageExtensionOptions keyUsage)
            {
                throw new ArgumentException(
                    $"Expected {nameof(KeyUsageExtensionOptions)}.",
                    nameof(extension));
            }

            int usage = 0;

            if (keyUsage.DigitalSignature)
                usage |= KeyUsage.DigitalSignature;

            if (keyUsage.NonRepudiation)
                usage |= KeyUsage.NonRepudiation;

            if (keyUsage.KeyEncipherment)
                usage |= KeyUsage.KeyEncipherment;

            if (keyUsage.DataEncipherment)
                usage |= KeyUsage.DataEncipherment;

            if (keyUsage.KeyAgreement)
                usage |= KeyUsage.KeyAgreement;

            if (keyUsage.KeyCertSign)
                usage |= KeyUsage.KeyCertSign;

            if (keyUsage.CrlSign)
                usage |= KeyUsage.CrlSign;

            if (keyUsage.EncipherOnly)
                usage |= KeyUsage.EncipherOnly;

            if (keyUsage.DecipherOnly)
                usage |= KeyUsage.DecipherOnly;

            return new KeyUsage(usage);
        }

        public bool CanHandle(CertificateExtensionOptionsBase extension)
        {
            return extension is KeyUsageExtensionOptions;
        }
    }
}
