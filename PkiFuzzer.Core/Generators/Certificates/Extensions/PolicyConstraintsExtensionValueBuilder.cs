using Org.BouncyCastle.Asn1;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    public sealed class PolicyConstraintsExtensionValueBuilder : IX509ExtensionValueBuilder
    {
        public bool CanHandle(CertificateExtensionOptionsBase extension)
        {
            return extension is PolicyConstraintsExtensionOptions;
        }

        public Asn1Encodable Build(CertificateExtensionOptionsBase extension,
                                   X509ExtensionBuildContext context)
        {
            if (extension is not PolicyConstraintsExtensionOptions policyConstraints)
            {
                throw new ArgumentException(
                    $"Expected {nameof(PolicyConstraintsExtensionOptions)}.",
                    nameof(extension));
            }

            return CreatePolicyConstraintsValue(policyConstraints);
        }

        private static Asn1Encodable CreatePolicyConstraintsValue(PolicyConstraintsExtensionOptions extension)
        {
            ArgumentNullException.ThrowIfNull(extension);

            if (extension.EncodeExtensionAsUtf8String)
            {
                return new DerUtf8String("invalid-policy-constraints");
            }

            bool hasRequireExplicitPolicy =
                extension.IncludeRequireExplicitPolicy ||
                extension.GenerateNegativeRequireExplicitPolicy;

            bool hasInhibitPolicyMapping =
                extension.IncludeInhibitPolicyMapping ||
                extension.GenerateNegativeInhibitPolicyMapping;

            if (!hasRequireExplicitPolicy &&
                !hasInhibitPolicyMapping &&
                !extension.AllowEmptyExtension)
            {
                throw new ArgumentException(
                    "At least one PolicyConstraints field is required unless empty PolicyConstraints extension is explicitly allowed.",
                    nameof(extension));
            }

            Asn1EncodableVector sequence = [];

            if (hasRequireExplicitPolicy)
            {
                sequence.Add(CreateRequireExplicitPolicy(extension));
            }

            if (hasInhibitPolicyMapping)
            {
                sequence.Add(CreateInhibitPolicyMapping(extension));
            }

            return new DerSequence(sequence);
        }

        private static DerTaggedObject CreateRequireExplicitPolicy(PolicyConstraintsExtensionOptions extension)
        {
            int value = extension.GenerateNegativeRequireExplicitPolicy
                ? -1
                : extension.RequireExplicitPolicy;

            if (!extension.GenerateNegativeRequireExplicitPolicy)
            {
                ValidateSkipCerts(value, nameof(extension.RequireExplicitPolicy));
            }

            int tagNumber = extension.UseInvalidRequireExplicitPolicyTag
                ? 2
                : 0;

            return new DerTaggedObject(
                extension.UseExplicitTaggingForRequireExplicitPolicy,
                tagNumber,
                new DerInteger(value));
        }

        private static DerTaggedObject CreateInhibitPolicyMapping(PolicyConstraintsExtensionOptions extension)
        {
            int value = extension.GenerateNegativeInhibitPolicyMapping
                ? -1
                : extension.InhibitPolicyMapping;

            if (!extension.GenerateNegativeInhibitPolicyMapping)
            {
                ValidateSkipCerts(value, nameof(extension.InhibitPolicyMapping));
            }

            int tagNumber = extension.UseInvalidInhibitPolicyMappingTag
                ? 3
                : 1;

            return new DerTaggedObject(
                extension.UseExplicitTaggingForInhibitPolicyMapping,
                tagNumber,
                new DerInteger(value));
        }

        private static void ValidateSkipCerts(int value, string fieldName)
        {
            if (value < 0)
            {
                throw new ArgumentOutOfRangeException(
                    fieldName,
                    value,
                    "PolicyConstraints skipCerts value must be greater than or equal to zero.");
            }
        }
    }
}