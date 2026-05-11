using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;
using PkiFuzzer.Core.Utils;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    public sealed class AuthorityInformationAccessExtensionValueBuilder : IX509ExtensionValueBuilder
    {
        public bool CanHandle(CertificateExtensionOptionsBase extension)
        {
            return extension is AuthorityInformationAccessExtensionOptions;
        }

        public Asn1Encodable Build(CertificateExtensionOptionsBase extension,
                                   X509ExtensionBuildContext context)
        {
            if (extension is not AuthorityInformationAccessExtensionOptions authorityInformationAccess)
            {
                throw new ArgumentException(
                    $"Expected {nameof(AuthorityInformationAccessExtensionOptions)}.",
                    nameof(extension));
            }

            return CreateAuthorityInformationAccessValue(authorityInformationAccess);
        }

        private static AuthorityInformationAccess CreateAuthorityInformationAccessValue(
            AuthorityInformationAccessExtensionOptions extension)
        {
            ArgumentNullException.ThrowIfNull(extension);

            AccessDescription[] accessDescriptions =
            [
                .. extension.AccessDescriptions.Select(entry =>
                    CreateAccessDescription(entry, extension.AllowEmptyAccessLocationValue))
            ];

            return new AuthorityInformationAccess(accessDescriptions);
        }

        private static AccessDescription CreateAccessDescription(
            AuthorityInformationAccessEntry entry,
            bool allowEmptyAccessLocationValue)
        {
            ArgumentNullException.ThrowIfNull(entry);

            if (!ObjectIdentifierUtils.IsValidOid(entry.AccessMethodOid))
            {
                throw new ArgumentException(
                    $"Invalid AIA access method OID '{entry.AccessMethodOid}'.",
                    nameof(entry));
            }

            if (!allowEmptyAccessLocationValue &&
                string.IsNullOrWhiteSpace(entry.AccessLocationValue))
            {
                throw new ArgumentException(
                    "AIA access location value is required.",
                    nameof(entry));
            }

            DerObjectIdentifier? accessMethod =
                ObjectIdentifierUtils.Create(entry.AccessMethodOid);

            GeneralName accessLocation =
                CreateGeneralName(
                    entry.AccessLocationKind,
                    entry.AccessLocationValue ?? string.Empty,
                    allowEmptyAccessLocationValue);

            return new AccessDescription(accessMethod, accessLocation);
        }

        private static GeneralName CreateGeneralName(
            GeneralNameKind kind,
            string value,
            bool allowEmptyValue)
        {
            if (!allowEmptyValue && string.IsNullOrWhiteSpace(value))
            {
                throw new ArgumentException(
                    $"{kind} value is required.",
                    nameof(value));
            }

            string trimmedValue = value.Trim();

            return kind switch
            {
                GeneralNameKind.Rfc822Name =>
                    new GeneralName(GeneralName.Rfc822Name, trimmedValue),

                GeneralNameKind.DnsName =>
                    new GeneralName(GeneralName.DnsName, trimmedValue),

                GeneralNameKind.DirectoryName =>
                    string.IsNullOrWhiteSpace(trimmedValue)
                        ? new GeneralName(
                            GeneralName.DirectoryName,
                            X509Name.GetInstance(new DerSequence()))
                        : new GeneralName(
                            GeneralName.DirectoryName,
                            new X509Name(trimmedValue)),

                GeneralNameKind.UniformResourceIdentifier =>
                    new GeneralName(GeneralName.UniformResourceIdentifier, trimmedValue),

                GeneralNameKind.IPAddress =>
                    new GeneralName(GeneralName.IPAddress, trimmedValue),

                GeneralNameKind.RegisteredID =>
                    new GeneralName(GeneralName.RegisteredID, trimmedValue),

                _ => throw new NotSupportedException(
                    $"GeneralName kind '{kind}' is not supported for Authority Information Access.")
            };
        }
    }
}