using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;
using PkiFuzzer.Core.Utils;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    public sealed class NameConstraintsExtensionValueBuilder : IX509ExtensionValueBuilder
    {
        public bool CanHandle(CertificateExtensionOptionsBase extension)
        {
            return extension is NameConstraintsExtensionOptions;
        }

        public Asn1Encodable Build(
            CertificateExtensionOptionsBase extension,
            X509ExtensionBuildContext context)
        {
            if (extension is not NameConstraintsExtensionOptions nameConstraints)
            {
                throw new ArgumentException(
                    $"Expected {nameof(NameConstraintsExtensionOptions)}.",
                    nameof(extension));
            }

            return CreateNameConstraintsValue(nameConstraints);
        }

        private static NameConstraints CreateNameConstraintsValue(NameConstraintsExtensionOptions extension)
        {
            ArgumentNullException.ThrowIfNull(extension);

            if (extension.PermittedSubtrees.Count == 0 &&
                extension.ExcludedSubtrees.Count == 0 &&
                !extension.AllowEmptyExtension)
            {
                throw new ArgumentException(
                    "At least one permitted or excluded subtree is required unless empty NameConstraints extension is explicitly allowed.",
                    nameof(extension));
            }

            List<GeneralSubtree>? permittedSubtrees =
                extension.PermittedSubtrees.Count == 0 && !extension.AllowEmptyExtension
                    ? null
                    : [.. extension.PermittedSubtrees.Select(entry => CreateGeneralSubtree(entry, extension))];

            List<GeneralSubtree>? excludedSubtrees =
                extension.ExcludedSubtrees.Count == 0 && !extension.AllowEmptyExtension
                    ? null
                    : [.. extension.ExcludedSubtrees.Select(entry => CreateGeneralSubtree(entry, extension))];

            return new NameConstraints(
                (IList<GeneralSubtree>?)permittedSubtrees,
                (IList<GeneralSubtree>?)excludedSubtrees);
        }

        private static GeneralSubtree CreateGeneralSubtree(NameConstraintSubtreeEntry entry,
                                                           NameConstraintsExtensionOptions options)
        {
            ArgumentNullException.ThrowIfNull(entry);
            ArgumentNullException.ThrowIfNull(options);

            if (!options.AllowEmptySubtreeValue &&
                string.IsNullOrWhiteSpace(entry.Value))
            {
                throw new ArgumentException(
                    "Name constraint subtree value is required.",
                    nameof(entry));
            }

            if (entry.Kind == GeneralNameKind.RegisteredID &&
                !string.IsNullOrWhiteSpace(entry.Value) &&
                !ObjectIdentifierUtils.IsValidOid(entry.Value))
            {
                throw new ArgumentException(
                    $"Invalid registeredID OID '{entry.Value}'.",
                    nameof(entry));
            }

            if (entry.Kind == GeneralNameKind.IPAddress &&
                !options.AllowIpWithoutNetmask &&
                !string.IsNullOrWhiteSpace(entry.Value) &&
                !entry.Value.Contains('/'))
            {
                throw new ArgumentException(
                    "Name constraint iPAddress should include a netmask, for example 192.0.2.0/24.",
                    nameof(entry));
            }

            GeneralName baseName = CreateGeneralName(
                entry.Kind,
                entry.Value ?? string.Empty,
                options.AllowEmptySubtreeValue);

            BigInteger? minimum = entry.IncludeMinimum
                ? BigInteger.ValueOf(entry.Minimum)
                : null;

            BigInteger? maximum = entry.IncludeMaximum
                ? BigInteger.ValueOf(entry.Maximum)
                : null;

            return minimum is null && maximum is null
                ? new GeneralSubtree(baseName)
                : new GeneralSubtree(baseName, minimum, maximum);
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

                GeneralNameKind.UniformResourceIdentifier =>
                    new GeneralName(GeneralName.UniformResourceIdentifier, trimmedValue),

                GeneralNameKind.IPAddress =>
                    new GeneralName(GeneralName.IPAddress, trimmedValue),

                GeneralNameKind.DirectoryName =>
                    string.IsNullOrWhiteSpace(trimmedValue)
                        ? new GeneralName(
                            GeneralName.DirectoryName,
                            X509Name.GetInstance(new DerSequence()))
                        : new GeneralName(
                            GeneralName.DirectoryName,
                            new X509Name(trimmedValue)),

                GeneralNameKind.RegisteredID =>
                    new GeneralName(
                        GeneralName.RegisteredID,
                        ObjectIdentifierUtils.Normalize(trimmedValue)),

                _ => throw new NotSupportedException(
                    $"GeneralName kind '{kind}' is not supported for Name Constraints.")
            };
        }
    }
}