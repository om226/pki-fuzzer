using Org.BouncyCastle.Asn1;
using PkiFuzzer.Core.Constants.Oid;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;
using PkiFuzzer.Core.Utils;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    public sealed class PolicyMappingsExtensionValueBuilder : IX509ExtensionValueBuilder
    {
        public bool CanHandle(CertificateExtensionOptionsBase extension)
        {
            return extension is PolicyMappingsExtensionOptions;
        }

        public Asn1Encodable Build(CertificateExtensionOptionsBase extension,
                                   X509ExtensionBuildContext context)
        {
            if (extension is not PolicyMappingsExtensionOptions policyMappings)
            {
                throw new ArgumentException(
                    $"Expected {nameof(PolicyMappingsExtensionOptions)}.",
                    nameof(extension));
            }

            return CreatePolicyMappingsValue(policyMappings);
        }

        private static DerSequence CreatePolicyMappingsValue(PolicyMappingsExtensionOptions extension)
        {
            ArgumentNullException.ThrowIfNull(extension);

            if (extension.Mappings.Count == 0 &&
                !extension.AllowEmptyExtension)
            {
                throw new ArgumentException(
                    "At least one policy mapping is required unless empty PolicyMappings extension is explicitly allowed.",
                    nameof(extension));
            }

            Asn1EncodableVector mappings = [];

            foreach (PolicyMappingEntry mapping in extension.Mappings)
            {
                mappings.Add(CreatePolicyMapping(mapping, extension));
            }

            return new DerSequence(mappings);
        }

        private static DerSequence CreatePolicyMapping(PolicyMappingEntry mapping,
                                                       PolicyMappingsExtensionOptions options)
        {
            ArgumentNullException.ThrowIfNull(mapping);
            ArgumentNullException.ThrowIfNull(options);

            Asn1Encodable issuerDomainPolicy = CreatePolicyIdentifier(
                mapping.IssuerDomainPolicyOid,
                nameof(mapping.IssuerDomainPolicyOid),
                options);

            Asn1Encodable subjectDomainPolicy = CreatePolicyIdentifier(
                mapping.SubjectDomainPolicyOid,
                nameof(mapping.SubjectDomainPolicyOid),
                options);

            return new DerSequence(
                issuerDomainPolicy,
                subjectDomainPolicy);
        }

        private static Asn1Encodable CreatePolicyIdentifier(string? oid,
                                                            string fieldName,
                                                            PolicyMappingsExtensionOptions options)
        {
            string value = oid?.Trim() ?? string.Empty;

            if (!options.AllowEmptyPolicyOid &&
                string.IsNullOrWhiteSpace(value))
            {
                throw new ArgumentException(
                    $"{fieldName} is required.",
                    fieldName);
            }

            if (!options.AllowAnyPolicy &&
                value == CertificatePolicyObjectIdentifiers.AnyPolicy.Id)
            {
                throw new ArgumentException(
                    $"{fieldName} must not be anyPolicy ({CertificatePolicyObjectIdentifiers.AnyPolicy.Id}).",
                    fieldName);
            }

            if (options.EncodeInvalidOidAsUtf8String)
            {
                return new DerUtf8String(value);
            }

            if (!ObjectIdentifierUtils.IsValidOid(value))
            {
                throw new ArgumentException(
                    $"{fieldName} must be a valid object identifier.",
                    fieldName);
            }

            return new DerObjectIdentifier(value);
        }
    }
}