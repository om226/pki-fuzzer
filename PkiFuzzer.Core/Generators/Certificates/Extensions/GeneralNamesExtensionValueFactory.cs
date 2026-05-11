using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;
using PkiFuzzer.Core.Utils;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    internal static class GeneralNamesExtensionValueFactory
    {
        public static GeneralNames Create(GeneralNamesExtensionOptionsBase extension)
        {
            ArgumentNullException.ThrowIfNull(extension);

            GeneralName[] names =
            [
                .. extension.Names.Select(entry =>
                {
                    ValidateGeneralNameEntry(entry, extension.AllowEmptyGeneralNameValues);
                    return CreateGeneralName(entry, extension.AllowEmptyGeneralNameValues);
                })
            ];

            return new GeneralNames(names);
        }

        private static GeneralName CreateGeneralName(
            GeneralNameEntry entry,
            bool allowEmptyValues)
        {
            string value = entry.Value ?? string.Empty;

            return entry.Kind switch
            {
                GeneralNameKind.OtherName =>
                    CreateOtherName(entry, allowEmptyValues),

                GeneralNameKind.Rfc822Name =>
                    new GeneralName(GeneralName.Rfc822Name, value),

                GeneralNameKind.DnsName =>
                    new GeneralName(GeneralName.DnsName, value),

                GeneralNameKind.X400Address =>
                    CreateX400Address(entry),

                GeneralNameKind.DirectoryName =>
                    CreateDirectoryName(value),

                GeneralNameKind.EdiPartyName =>
                    CreateEdiPartyName(entry),

                GeneralNameKind.UniformResourceIdentifier =>
                    new GeneralName(GeneralName.UniformResourceIdentifier, value),

                GeneralNameKind.IPAddress =>
                    new GeneralName(GeneralName.IPAddress, value),

                GeneralNameKind.RegisteredID =>
                    new GeneralName(GeneralName.RegisteredID, value),

                _ => throw new NotSupportedException(
                    $"Unsupported GeneralName kind '{entry.Kind}'.")
            };
        }

        private static GeneralName CreateOtherName(
            GeneralNameEntry entry,
            bool allowEmptyValues)
        {
            if (string.IsNullOrWhiteSpace(entry.OtherNameTypeOid))
            {
                throw new ArgumentException(
                    "otherName.type-id is required.",
                    nameof(entry));
            }

            string value = entry.Value ?? string.Empty;

            if (!allowEmptyValues && string.IsNullOrWhiteSpace(value))
            {
                throw new ArgumentException(
                    "otherName.value is required.",
                    nameof(entry));
            }

            Asn1EncodableVector otherName = [];

            otherName.Add(ObjectIdentifierUtils.Create(entry.OtherNameTypeOid));

            otherName.Add(new DerTaggedObject(
                isExplicit: true,
                tagNo: 0,
                obj: EncodeDirectoryStringValue(entry.OtherNameEncoding, value)));

            return new GeneralName(
                GeneralName.OtherName,
                new DerSequence(otherName));
        }

        private static GeneralName CreateX400Address(GeneralNameEntry entry)
        {
            if (string.IsNullOrWhiteSpace(entry.Value))
            {
                throw new ArgumentException(
                    "x400Address DER HEX value is required.",
                    nameof(entry));
            }

            Asn1Object asn1Object = Asn1Utils.ParseDerHex(entry.Value);

            if (asn1Object is not Asn1Sequence sequence)
            {
                throw new ArgumentException(
                    "x400Address must be provided as DER HEX containing an ASN.1 SEQUENCE.",
                    nameof(entry));
            }

            return new GeneralName(
                GeneralName.X400Address,
                sequence);
        }

        private static GeneralName CreateDirectoryName(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                return new GeneralName(
                    GeneralName.DirectoryName,
                    X509Name.GetInstance(new DerSequence()));
            }

            return new GeneralName(
                GeneralName.DirectoryName,
                new X509Name(value));
        }

        private static GeneralName CreateEdiPartyName(GeneralNameEntry entry)
        {
            if (string.IsNullOrWhiteSpace(entry.EdiPartyName))
            {
                throw new ArgumentException(
                    "ediPartyName.partyName is required.",
                    nameof(entry));
            }

            Asn1EncodableVector ediPartyName = [];

            if (!string.IsNullOrWhiteSpace(entry.EdiPartyNameAssigner))
            {
                ediPartyName.Add(new DerTaggedObject(
                    isExplicit: false,
                    tagNo: 0,
                    obj: EncodeDirectoryStringValue(
                        entry.EdiPartyNameAssignerEncoding,
                        entry.EdiPartyNameAssigner.Trim())));
            }

            ediPartyName.Add(new DerTaggedObject(
                isExplicit: false,
                tagNo: 1,
                obj: EncodeDirectoryStringValue(
                    entry.EdiPartyNameEncoding,
                    entry.EdiPartyName.Trim())));

            return new GeneralName(
                GeneralName.EdiPartyName,
                new DerSequence(ediPartyName));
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
                    new DerUniversalString(StringUtils.EncodeUniversalString(value)),

                _ => throw new NotSupportedException(
                    $"Unsupported string encoding '{encoding}'.")
            };
        }

        private static void ValidateGeneralNameEntry(
            GeneralNameEntry entry,
            bool allowEmptyValues)
        {
            ArgumentNullException.ThrowIfNull(entry);

            string value = entry.Value ?? string.Empty;

            if (!allowEmptyValues &&
                entry.Kind is not GeneralNameKind.EdiPartyName &&
                string.IsNullOrWhiteSpace(value))
            {
                throw new ArgumentException(
                    $"{entry.Kind} value is required.",
                    nameof(entry));
            }

            if (entry.Kind == GeneralNameKind.OtherName &&
                string.IsNullOrWhiteSpace(entry.OtherNameTypeOid))
            {
                throw new ArgumentException(
                    "otherName.type-id is required.",
                    nameof(entry));
            }

            if (entry.Kind == GeneralNameKind.EdiPartyName &&
                string.IsNullOrWhiteSpace(entry.EdiPartyName))
            {
                throw new ArgumentException(
                    "ediPartyName.partyName is required.",
                    nameof(entry));
            }

            if (entry.Kind == GeneralNameKind.RegisteredID)
            {
                ObjectIdentifierUtils.Create(value);
            }

            if (entry.Kind == GeneralNameKind.IPAddress &&
                string.IsNullOrWhiteSpace(value))
            {
                throw new ArgumentException(
                    "iPAddress cannot be empty because it must be encoded as a valid OCTET STRING.",
                    nameof(entry));
            }

            if (entry.Kind == GeneralNameKind.X400Address &&
                string.IsNullOrWhiteSpace(value))
            {
                throw new ArgumentException(
                    "x400Address cannot be empty because it must be provided as DER HEX.",
                    nameof(entry));
            }
        }
    }
}