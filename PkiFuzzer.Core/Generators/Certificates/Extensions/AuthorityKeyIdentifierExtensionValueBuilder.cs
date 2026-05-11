using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.X509;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;
using PkiFuzzer.Core.Utils;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    public sealed class AuthorityKeyIdentifierExtensionValueBuilder : IX509ExtensionValueBuilder
    {
        public bool CanHandle(CertificateExtensionOptionsBase extension)
        {
            return extension is AuthorityKeyIdentifierExtensionOptions;
        }

        public Asn1Encodable Build(
            CertificateExtensionOptionsBase extension,
            X509ExtensionBuildContext context)
        {
            if (extension is not AuthorityKeyIdentifierExtensionOptions authorityKeyIdentifier)
            {
                throw new ArgumentException(
                    $"Expected {nameof(AuthorityKeyIdentifierExtensionOptions)}.",
                    nameof(extension));
            }

            ArgumentNullException.ThrowIfNull(context);

            return authorityKeyIdentifier.Source switch
            {
                AuthorityKeyIdentifierSource.DerivedFromIssuerPublicKey =>
                    CreateFromIssuerPublicKey(context),

                AuthorityKeyIdentifierSource.IssuerNameAndSerial =>
                    CreateFromIssuerNameAndSerial(context),

                AuthorityKeyIdentifierSource.CustomKeyIdentifierHex =>
                    CreateCustomKeyIdentifier(authorityKeyIdentifier),

                _ => throw new NotSupportedException(
                    $"Unsupported Authority Key Identifier source '{authorityKeyIdentifier.Source}'.")
            };
        }

        private static AuthorityKeyIdentifier CreateFromIssuerPublicKey(
            X509ExtensionBuildContext context)
        {
            if (context.IssuerPublicKey is null)
            {
                throw new InvalidOperationException(
                    "Issuer public key is required to derive Authority Key Identifier.");
            }

            SubjectPublicKeyInfo subjectPublicKeyInfo =
                SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(context.IssuerPublicKey);

            return Org.BouncyCastle.X509.Extension.X509ExtensionUtilities.CreateAuthorityKeyIdentifier(
                subjectPublicKeyInfo);
        }

        private static AuthorityKeyIdentifier CreateFromIssuerNameAndSerial(
            X509ExtensionBuildContext context)
        {
            if (context.IssuerName is null)
            {
                throw new InvalidOperationException(
                    "Issuer name is required to create Authority Key Identifier from issuer name and serial.");
            }

            if (context.IssuerSerialNumber is null)
            {
                throw new InvalidOperationException(
                    "Issuer serial number is required to create Authority Key Identifier from issuer name and serial.");
            }

            GeneralNames authorityCertIssuer = new(
                new GeneralName(context.IssuerName));

            return new AuthorityKeyIdentifier(
                authorityCertIssuer,
                context.IssuerSerialNumber);
        }

        private static AuthorityKeyIdentifier CreateCustomKeyIdentifier(
            AuthorityKeyIdentifierExtensionOptions extension)
        {
            string value = extension.CustomKeyIdentifierHex ?? string.Empty;

            if (string.IsNullOrWhiteSpace(value))
            {
                if (extension.AllowEmptyKeyIdentifier)
                {
                    return new AuthorityKeyIdentifier([]);
                }

                throw new ArgumentException(
                    "Custom Authority Key Identifier HEX value is required.",
                    nameof(extension));
            }

            return new AuthorityKeyIdentifier(
                Asn1Utils.ParseHexBytes(value));
        }
    }
}