using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;
using PkiFuzzer.Core.Utils;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    public sealed class CertificatePoliciesExtensionValueBuilder : IX509ExtensionValueBuilder
    {
        public bool CanHandle(CertificateExtensionOptionsBase extension)
        {
            return extension is CertificatePoliciesExtensionOptions;
        }

        public Asn1Encodable Build(CertificateExtensionOptionsBase extension,
                                   X509ExtensionBuildContext context)
        {
            if (extension is not CertificatePoliciesExtensionOptions certificatePolicies)
            {
                throw new ArgumentException(
                    $"Expected {nameof(CertificatePoliciesExtensionOptions)}.",
                    nameof(extension));
            }

            return CreateCertificatePoliciesValue(certificatePolicies);
        }

        private static DerSequence CreateCertificatePoliciesValue(CertificatePoliciesExtensionOptions extension)
        {
            ArgumentNullException.ThrowIfNull(extension);

            if (extension.Policies.Count == 0 && !extension.AllowEmptyPoliciesSequence)
            {
                throw new ArgumentException(
                    "At least one certificate policy is required unless empty policies sequence is explicitly allowed.",
                    nameof(extension));
            }

            Asn1EncodableVector policiesVector = [];

            foreach (CertificatePolicyEntry policy in extension.Policies)
            {
                policiesVector.Add(CreatePolicyInformation(policy, extension));
            }

            return new DerSequence(policiesVector);
        }

        private static DerSequence CreatePolicyInformation(CertificatePolicyEntry policy,
                                                           CertificatePoliciesExtensionOptions options)
        {
            ArgumentNullException.ThrowIfNull(policy);

            if (!ObjectIdentifierUtils.IsValidOid(policy.PolicyOid))
            {
                throw new ArgumentException(
                    $"Invalid certificate policy OID '{policy.PolicyOid}'.",
                    nameof(policy));
            }

            Asn1EncodableVector policyInformationVector =
            [
                ObjectIdentifierUtils.Create(policy.PolicyOid)
            ];

            List<Asn1Encodable> qualifiers = [];

            if (policy.IncludeCpsUri)
            {
                qualifiers.Add(CreateCpsQualifier(policy, options.AllowEmptyCpsUri));
            }

            if (policy.IncludeUserNotice)
            {
                qualifiers.Add(CreateUserNoticeQualifier(policy, options.AllowEmptyUserNotice));
            }

            if (qualifiers.Count > 0)
            {
                policyInformationVector.Add(new DerSequence(qualifiers.ToArray()));
            }

            return new DerSequence(policyInformationVector);
        }

        private static DerSequence CreateCpsQualifier(CertificatePolicyEntry policy,
                                                      bool allowEmptyCpsUri)
        {
            string cpsUri = policy.CpsUri ?? string.Empty;

            if (!allowEmptyCpsUri && string.IsNullOrWhiteSpace(cpsUri))
            {
                throw new ArgumentException(
                    "CPS URI is required when CPS qualifier is enabled.",
                    nameof(policy));
            }

            return new DerSequence(
                PolicyQualifierID.IdQtCps,
                new DerIA5String(cpsUri.Trim()));
        }

        private static DerSequence CreateUserNoticeQualifier(CertificatePolicyEntry policy,
                                                             bool allowEmptyUserNotice)
        {
            Asn1Encodable userNotice = CreateUserNotice(policy, allowEmptyUserNotice);

            return new DerSequence(
                PolicyQualifierID.IdQtUnotice,
                userNotice);
        }

        private static DerSequence CreateUserNotice(CertificatePolicyEntry policy,
                                                    bool allowEmptyUserNotice)
        {
            bool hasOrganization =
                !string.IsNullOrWhiteSpace(policy.UserNoticeOrganization);

            bool hasExplicitText =
                !string.IsNullOrWhiteSpace(policy.UserNoticeExplicitText);

            bool hasNoticeNumbers =
                !string.IsNullOrWhiteSpace(policy.UserNoticeNumbers);

            if (!allowEmptyUserNotice && !hasOrganization && !hasExplicitText)
            {
                throw new ArgumentException(
                    "UserNotice requires an organization or explicit text unless empty UserNotice is explicitly allowed.",
                    nameof(policy));
            }

            Asn1EncodableVector userNoticeVector = [];

            if (hasOrganization || hasNoticeNumbers)
            {
                userNoticeVector.Add(CreateNoticeReference(policy));
            }

            if (hasExplicitText)
            {
                userNoticeVector.Add(EncodeDisplayText(
                    policy.UserNoticeTextEncoding,
                    policy.UserNoticeExplicitText!.Trim()));
            }

            return new DerSequence(userNoticeVector);
        }

        private static DerSequence CreateNoticeReference(CertificatePolicyEntry policy)
        {
            Asn1Encodable organization = EncodeDisplayText(
                policy.UserNoticeTextEncoding,
                policy.UserNoticeOrganization?.Trim() ?? string.Empty);

            DerSequence noticeNumbers = CreateNoticeNumbers(policy.UserNoticeNumbers);

            return new DerSequence(
                organization,
                noticeNumbers);
        }

        private static DerSequence CreateNoticeNumbers(string? noticeNumbersText)
        {
            if (string.IsNullOrWhiteSpace(noticeNumbersText))
            {
                return new DerSequence();
            }

            Asn1EncodableVector vector = [];

            string[] tokens = noticeNumbersText
                .Split([',', ';', ' ', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries);

            foreach (string token in tokens)
            {
                if (!int.TryParse(token.Trim(), out int number))
                {
                    throw new ArgumentException(
                        $"Invalid UserNotice notice number '{token}'.",
                        nameof(noticeNumbersText));
                }

                vector.Add(new DerInteger(number));
            }

            return new DerSequence(vector);
        }

        private static Asn1Encodable EncodeDisplayText(CertificatePolicyDisplayTextEncoding encoding,
                                                       string value)
        {
            return encoding switch
            {
                CertificatePolicyDisplayTextEncoding.Utf8String =>
                    new DerUtf8String(value),

                CertificatePolicyDisplayTextEncoding.Ia5String =>
                    new DerIA5String(value),

                CertificatePolicyDisplayTextEncoding.VisibleString =>
                    new DerVisibleString(value),

                CertificatePolicyDisplayTextEncoding.BmpString =>
                    new DerBmpString(value),

                _ => throw new NotSupportedException(
                    $"Unsupported Certificate Policies DisplayText encoding '{encoding}'.")
            };
        }
    }
}