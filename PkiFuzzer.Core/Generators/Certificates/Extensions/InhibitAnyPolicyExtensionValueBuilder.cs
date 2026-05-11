using Org.BouncyCastle.Asn1;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    public sealed class InhibitAnyPolicyExtensionValueBuilder : IX509ExtensionValueBuilder
    {
        public bool CanHandle(CertificateExtensionOptionsBase extension)
        {
            return extension is InhibitAnyPolicyExtensionOptions;
        }

        public Asn1Encodable Build(CertificateExtensionOptionsBase extension,
                                   X509ExtensionBuildContext context)
        {
            if (extension is not InhibitAnyPolicyExtensionOptions inhibitAnyPolicy)
            {
                throw new ArgumentException(
                    $"Expected {nameof(InhibitAnyPolicyExtensionOptions)}.",
                    nameof(extension));
            }

            if (inhibitAnyPolicy.SkipCerts < 0 &&
                !inhibitAnyPolicy.AllowNegativeSkipCerts)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(extension),
                    inhibitAnyPolicy.SkipCerts,
                    "skipCerts cannot be negative unless negative skipCerts is explicitly allowed.");
            }

            if (inhibitAnyPolicy.EncodeSkipCertsAsUtf8String)
            {
                return new DerUtf8String(inhibitAnyPolicy.SkipCerts.ToString());
            }

            return new DerInteger(inhibitAnyPolicy.SkipCerts);
        }
    }
}