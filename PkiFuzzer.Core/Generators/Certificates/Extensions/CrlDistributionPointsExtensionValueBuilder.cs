using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X500;
using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;
using PkiFuzzer.Core.Utils;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    public sealed class CrlDistributionPointsExtensionValueBuilder : IX509ExtensionValueBuilder
    {
        public bool CanHandle(CertificateExtensionOptionsBase extension)
        {
            return extension.GetType() == typeof(CrlDistributionPointsExtensionOptions);
        }

        public Asn1Encodable Build(CertificateExtensionOptionsBase extension,
                                   X509ExtensionBuildContext context)
        {
            if (extension is not CrlDistributionPointsExtensionOptions crlDistributionPoints)
            {
                throw new ArgumentException(
                    $"Expected {nameof(CrlDistributionPointsExtensionOptions)}.",
                    nameof(extension));
            }

            return CreateCrlDistributionPointsValue(crlDistributionPoints);
        }

        internal static CrlDistPoint CreateCrlDistributionPointsValue(CrlDistributionPointsExtensionOptions extension)
        {
            DistributionPoint[] distributionPoints =
            [
                .. extension.DistributionPoints.Select(entry =>
                    CreateDistributionPoint(entry, extension))
            ];

            return new CrlDistPoint(distributionPoints);
        }

        private static DistributionPoint CreateDistributionPoint(CrlDistributionPointEntry entry,
                                                                 CrlDistributionPointsExtensionOptions options)
        {
            ArgumentNullException.ThrowIfNull(entry);

            DistributionPointName? distributionPointName =
                CreateDistributionPointName(entry, options);

            ReasonFlags? reasons = CreateReasonFlags(entry.Reasons);

            GeneralNames? crlIssuer = entry.CrlIssuerNames.Count == 0
                ? null
                : CreateGeneralNames(entry.CrlIssuerNames, allowEmptyValues: false);

            if (distributionPointName is null &&
                reasons is null &&
                crlIssuer is null)
            {
                throw new ArgumentException(
                    "DistributionPoint cannot be empty. Add a name, reasons, or CRL issuer.");
            }

            return new DistributionPoint(
                distributionPointName,
                reasons,
                crlIssuer);
        }

        private static DistributionPointName? CreateDistributionPointName(CrlDistributionPointEntry entry,
                                                                          CrlDistributionPointsExtensionOptions options)
        {
            return entry.NameMode switch
            {
                CrlDistributionPointNameMode.FullName =>
                    CreateFullNameDistributionPointName(entry, options.AllowEmptyFullName),

                CrlDistributionPointNameMode.NameRelativeToCrlIssuer =>
                    CreateRelativeNameDistributionPointName(
                        entry,
                        options.AllowEmptyRelativeNameValue),

                CrlDistributionPointNameMode.Omitted =>
                    options.AllowDistributionPointWithoutName
                        ? null
                        : throw new ArgumentException(
                            "Distribution point name cannot be omitted unless explicitly allowed."),

                _ => throw new NotSupportedException(
                    $"Unsupported CRL distribution point name mode '{entry.NameMode}'.")
            };
        }

        private static DistributionPointName CreateFullNameDistributionPointName(
            CrlDistributionPointEntry entry,
            bool allowEmptyFullName)
        {
            if (entry.FullNameNames.Count == 0 && !allowEmptyFullName)
            {
                throw new ArgumentException(
                    "At least one fullName GeneralName is required.");
            }

            GeneralNames fullName = CreateGeneralNames(
                entry.FullNameNames,
                allowEmptyFullName);

            return new DistributionPointName(
                DistributionPointName.FullName,
                fullName);
        }

        private static DistributionPointName CreateRelativeNameDistributionPointName(
            CrlDistributionPointEntry entry,
            bool allowEmptyRelativeNameValue)
        {
            if (string.IsNullOrWhiteSpace(entry.RelativeNameOid))
            {
                throw new ArgumentException(
                    "Relative name OID is required.");
            }

            string value = entry.RelativeNameValue ?? string.Empty;

            if (!allowEmptyRelativeNameValue && string.IsNullOrWhiteSpace(value))
            {
                throw new ArgumentException(
                    "Relative name value is required.");
            }

            AttributeTypeAndValue attribute = new(
                ObjectIdentifierUtils.Create(entry.RelativeNameOid),
                EncodeDirectoryStringValue(entry.RelativeNameEncoding, value));

            Rdn rdn = new(attribute);

            return new DistributionPointName(
                DistributionPointName.NameRelativeToCrlIssuer,
                rdn);
        }

        private static GeneralNames CreateGeneralNames(
            IReadOnlyCollection<GeneralNameEntry> entries,
            bool allowEmptyValues)
        {
            GeneralName[] names =
            [
                .. entries.Select(entry => CreateGeneralName(entry, allowEmptyValues))
            ];

            return new GeneralNames(names);
        }

        private static GeneralName CreateGeneralName(
            GeneralNameEntry entry,
            bool allowEmptyValues)
        {
            ArgumentNullException.ThrowIfNull(entry);

            string value = entry.Value ?? string.Empty;

            if (!allowEmptyValues && string.IsNullOrWhiteSpace(value))
            {
                throw new ArgumentException(
                    $"{entry.Kind} value is required.");
            }

            return entry.Kind switch
            {
                GeneralNameKind.Rfc822Name =>
                    new GeneralName(GeneralName.Rfc822Name, value),

                GeneralNameKind.DnsName =>
                    new GeneralName(GeneralName.DnsName, value),

                GeneralNameKind.DirectoryName =>
                    string.IsNullOrWhiteSpace(value)
                        ? new GeneralName(
                            GeneralName.DirectoryName,
                            X509Name.GetInstance(new DerSequence()))
                        : new GeneralName(
                            GeneralName.DirectoryName,
                            new X509Name(value)),

                GeneralNameKind.UniformResourceIdentifier =>
                    new GeneralName(GeneralName.UniformResourceIdentifier, value),

                GeneralNameKind.IPAddress =>
                    new GeneralName(GeneralName.IPAddress, value),

                GeneralNameKind.RegisteredID =>
                    new GeneralName(GeneralName.RegisteredID, value),

                _ => throw new NotSupportedException(
                    $"GeneralName kind '{entry.Kind}' is not supported in CRL Distribution Points editor.")
            };
        }

        private static ReasonFlags? CreateReasonFlags(List<CrlReasonFlag> reasons)
        {
            if (reasons.Count == 0)
            {
                return null;
            }

            int flags = 0;

            foreach (CrlReasonFlag reason in reasons.Distinct())
            {
                flags |= reason switch
                {
                    CrlReasonFlag.Unused => ReasonFlags.Unused,
                    CrlReasonFlag.KeyCompromise => ReasonFlags.KeyCompromise,
                    CrlReasonFlag.CaCompromise => ReasonFlags.CACompromise,
                    CrlReasonFlag.AffiliationChanged => ReasonFlags.AffiliationChanged,
                    CrlReasonFlag.Superseded => ReasonFlags.Superseded,
                    CrlReasonFlag.CessationOfOperation => ReasonFlags.CessationOfOperation,
                    CrlReasonFlag.CertificateHold => ReasonFlags.CertificateHold,
                    CrlReasonFlag.PrivilegeWithdrawn => ReasonFlags.PrivilegeWithdrawn,
                    CrlReasonFlag.AaCompromise => ReasonFlags.AACompromise,
                    _ => throw new NotSupportedException(
                        $"Unsupported CRL reason flag '{reason}'.")
                };
            }

            return new ReasonFlags(flags);
        }

        private static Asn1Encodable EncodeDirectoryStringValue(
            SubjectFieldEncoding encoding,
            string value)
        {
            return encoding switch
            {
                SubjectFieldEncoding.Default =>
                    new DerUtf8String(value),

                SubjectFieldEncoding.Utf8String =>
                    new DerUtf8String(value),

                SubjectFieldEncoding.PrintableString =>
                    new DerPrintableString(value),

                SubjectFieldEncoding.Ia5String =>
                    new DerIA5String(value),

                SubjectFieldEncoding.BmpString =>
                    new DerBmpString(value),

                SubjectFieldEncoding.TeletexString =>
                    new DerT61String(value),

                SubjectFieldEncoding.UniversalString =>
                    new DerUniversalString(System.Text.Encoding.UTF32.GetBytes(value)),

                _ => throw new NotSupportedException(
                    $"Unsupported string encoding '{encoding}'.")
            };
        }
    }
}