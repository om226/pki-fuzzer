using System.Text;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;
using PkiFuzzer.Core.Utils;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    public sealed class SubjectDirectoryAttributesExtensionValueBuilder : IX509ExtensionValueBuilder
    {
        private const int Oug140MaximumAttributeValueLength = 64;

        public bool CanHandle(CertificateExtensionOptionsBase extension)
        {
            return extension is SubjectDirectoryAttributesExtensionOptions;
        }

        public Asn1Encodable Build(
            CertificateExtensionOptionsBase extension,
            X509ExtensionBuildContext context)
        {
            if (extension is not SubjectDirectoryAttributesExtensionOptions subjectDirectoryAttributes)
            {
                throw new ArgumentException(
                    $"Expected {nameof(SubjectDirectoryAttributesExtensionOptions)}.",
                    nameof(extension));
            }

            ValidateOptions(subjectDirectoryAttributes);

            if (subjectDirectoryAttributes.UseMalformedAttributeTypeEncoding)
            {
                return CreateMalformedSubjectDirectoryAttributesValue(subjectDirectoryAttributes.Attributes);
            }

            return CreateSubjectDirectoryAttributesValue(subjectDirectoryAttributes.Attributes);
        }

        private static void ValidateOptions(SubjectDirectoryAttributesExtensionOptions extension)
        {
            ArgumentNullException.ThrowIfNull(extension);

            if (extension.Attributes.Count == 0 && !extension.AllowEmptyExtension)
            {
                throw new ArgumentException(
                    "At least one Subject Directory Attribute is required unless empty extension is explicitly allowed.",
                    nameof(extension));
            }

            if (!extension.AllowDuplicateAttributeOids)
            {
                string[] duplicateOids =
                [
                    .. extension.Attributes
                        .Where(attribute => !string.IsNullOrWhiteSpace(attribute.AttributeOid))
                        .GroupBy(attribute => attribute.AttributeOid!.Trim())
                        .Where(group => group.Count() > 1)
                        .Select(group => group.Key)
                ];

                if (duplicateOids.Length > 0)
                {
                    throw new ArgumentException(
                        $"Duplicate Subject Directory Attribute OIDs are not allowed: {string.Join(", ", duplicateOids)}.",
                        nameof(extension));
                }
            }

            foreach (SubjectDirectoryAttributeEntry attribute in extension.Attributes)
            {
                ValidateAttribute(attribute, extension);
            }
        }

        private static void ValidateAttribute(
            SubjectDirectoryAttributeEntry attribute,
            SubjectDirectoryAttributesExtensionOptions options)
        {
            ArgumentNullException.ThrowIfNull(attribute);
            ArgumentNullException.ThrowIfNull(options);

            string oid = attribute.AttributeOid?.Trim() ?? string.Empty;
            string value = attribute.EffectiveValue;

            if (!options.AllowEmptyAttributeOid &&
                string.IsNullOrWhiteSpace(oid))
            {
                throw new ArgumentException(
                    "Subject Directory Attribute OID is required.",
                    nameof(attribute));
            }

            if (!options.UseMalformedAttributeTypeEncoding &&
                !string.IsNullOrWhiteSpace(oid) &&
                !ObjectIdentifierUtils.IsValidOid(oid))
            {
                throw new ArgumentException(
                    $"Invalid Subject Directory Attribute OID '{oid}'.",
                    nameof(attribute));
            }

            if (!options.AllowEmptyAttributeValue &&
                string.IsNullOrWhiteSpace(value))
            {
                throw new ArgumentException(
                    "Subject Directory Attribute value is required.",
                    nameof(attribute));
            }

            if (options.EnforceOug140Max64Characters &&
                value.Length > Oug140MaximumAttributeValueLength)
            {
                throw new ArgumentException(
                    $"OUG 140 Subject Directory Attribute value exceeds {Oug140MaximumAttributeValueLength} characters including prefix: '{value}'.",
                    nameof(attribute));
            }
        }

        private static SubjectDirectoryAttributes CreateSubjectDirectoryAttributesValue(
            IEnumerable<SubjectDirectoryAttributeEntry> entries)
        {
            List<AttributeX509> attributes = [];

            foreach (SubjectDirectoryAttributeEntry entry in entries)
            {
                attributes.Add(CreateAttribute(entry));
            }

            return new SubjectDirectoryAttributes(attributes);
        }

        private static AttributeX509 CreateAttribute(SubjectDirectoryAttributeEntry attribute)
        {
            DerObjectIdentifier attributeType = CreateAttributeType(attribute);
            Asn1Encodable attributeValue = CreateAttributeValue(attribute);

            return new AttributeX509(
                attributeType,
                new DerSet(attributeValue));
        }

        private static DerObjectIdentifier CreateAttributeType(
            SubjectDirectoryAttributeEntry attribute)
        {
            string oid = attribute.AttributeOid?.Trim() ?? string.Empty;

            if (string.IsNullOrWhiteSpace(oid))
            {
                return new DerObjectIdentifier("0.0");
            }

            return ObjectIdentifierUtils.Create(oid)!;
        }

        private static DerSequence CreateMalformedSubjectDirectoryAttributesValue(
            IEnumerable<SubjectDirectoryAttributeEntry> entries)
        {
            Asn1EncodableVector attributesVector = [];

            foreach (SubjectDirectoryAttributeEntry entry in entries)
            {
                attributesVector.Add(CreateMalformedAttribute(entry));
            }

            return new DerSequence(attributesVector);
        }

        private static DerSequence CreateMalformedAttribute(
            SubjectDirectoryAttributeEntry attribute)
        {
            string attributeTypeText = attribute.AttributeOid?.Trim() ?? string.Empty;

            Asn1Encodable attributeType = new DerUtf8String(attributeTypeText);
            Asn1Encodable attributeValue = CreateAttributeValue(attribute);

            return new DerSequence(
                attributeType,
                new DerSet(attributeValue));
        }

        private static Asn1Encodable CreateAttributeValue(
            SubjectDirectoryAttributeEntry attribute)
        {
            string value = attribute.EffectiveValue;

            return attribute.Encoding switch
            {
                SubjectDirectoryAttributeValueEncoding.Utf8String =>
                    new DerUtf8String(value),

                SubjectDirectoryAttributeValueEncoding.PrintableString =>
                    new DerPrintableString(value),

                SubjectDirectoryAttributeValueEncoding.Ia5String =>
                    new DerIA5String(value),

                SubjectDirectoryAttributeValueEncoding.BmpString =>
                    new DerBmpString(value),

                SubjectDirectoryAttributeValueEncoding.OctetStringUtf8 =>
                    new DerOctetString(Encoding.UTF8.GetBytes(value)),

                _ => throw new NotSupportedException(
                    $"Unsupported Subject Directory Attribute value encoding '{attribute.Encoding}'.")
            };
        }
    }
}