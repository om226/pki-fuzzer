using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;
using PkiFuzzer.Core.Utils;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    public sealed class SubjectKeyIdentifierExtensionValueBuilder : IX509ExtensionValueBuilder
    {
        public bool CanHandle(CertificateExtensionOptionsBase extension)
        {
            return extension is SubjectKeyIdentifierExtensionOptions;
        }

        public Asn1Encodable Build(CertificateExtensionOptionsBase extension,
                                   X509ExtensionBuildContext context)
        {
            if (extension is not SubjectKeyIdentifierExtensionOptions subjectKeyIdentifier)
            {
                throw new ArgumentException(
                    $"Expected {nameof(SubjectKeyIdentifierExtensionOptions)}.",
                    nameof(extension));
            }

            ArgumentNullException.ThrowIfNull(context);
            ArgumentNullException.ThrowIfNull(context.SubjectPublicKey);

            return subjectKeyIdentifier.Source switch
            {
                SubjectKeyIdentifierSource.DerivedFromSubjectPublicKey =>
                    CreateDerivedSubjectKeyIdentifier(context.SubjectPublicKey),

                SubjectKeyIdentifierSource.CustomHex =>
                    CreateCustomSubjectKeyIdentifier(subjectKeyIdentifier),

                _ => throw new NotSupportedException(
                    $"Unsupported SKI source '{subjectKeyIdentifier.Source}'.")
            };
        }

        private static SubjectKeyIdentifier CreateDerivedSubjectKeyIdentifier(
            AsymmetricKeyParameter subjectPublicKey)
        {
            SubjectPublicKeyInfo subjectPublicKeyInfo =
                SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(subjectPublicKey);

            return X509ExtensionUtilities.CreateSubjectKeyIdentifier(subjectPublicKeyInfo);
        }

        private static SubjectKeyIdentifier CreateCustomSubjectKeyIdentifier(
            SubjectKeyIdentifierExtensionOptions extension)
        {
            string value = extension.CustomKeyIdentifierHex ?? string.Empty;

            if (string.IsNullOrWhiteSpace(value))
            {
                if (extension.AllowEmptyKeyIdentifier)
                {
                    return new SubjectKeyIdentifier([]);
                }

                throw new ArgumentException(
                    "Custom Subject Key Identifier HEX value is required.",
                    nameof(extension));
            }

            return new SubjectKeyIdentifier(Asn1Utils.ParseHexBytes(value));
        }
    }
}
