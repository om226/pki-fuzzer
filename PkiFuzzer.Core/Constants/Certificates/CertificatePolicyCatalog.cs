using PkiFuzzer.Core.Constants.Oid;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Constants.Certificates
{
    public static class CertificatePolicyCatalog
    {
        private const string PkixGroup = "PKIX";
        private const string CabForumTlsGroup = "CAB Forum / TLS";
        private const string CabForumCodeSigningGroup = "CAB Forum / Code Signing";
        private const string CabForumSmimeGroup = "CAB Forum / S/MIME";
        private const string EtsiEn3194111Group = "ETSI EN 319 411-1";
        private const string EtsiEn3194112Group = "ETSI EN 319 411-2";
        private const string EtsiPsd2Group = "ETSI PSD2";
        private const string CustomGroup = "Custom";

        public static CertificatePolicyCatalogItem AnyPolicy { get; } = new()
        {
            Code = "anyPolicy",
            DisplayName = "anyPolicy",
            Oid = CertificatePolicyObjectIdentifiers.AnyPolicy.Id,
            Group = PkixGroup
        };

        public static CertificatePolicyCatalogItem CabForumExtendedValidation { get; } = new()
        {
            Code = "cabfExtendedValidation",
            DisplayName = "CABF Extended Validation",
            Oid = CertificatePolicyObjectIdentifiers.CabForumExtendedValidation.Id,
            Group = CabForumTlsGroup
        };

        public static CertificatePolicyCatalogItem CabForumDomainValidated { get; } = new()
        {
            Code = "cabfDomainValidated",
            DisplayName = "CABF Domain Validated",
            Oid = CertificatePolicyObjectIdentifiers.CabForumDomainValidated.Id,
            Group = CabForumTlsGroup
        };

        public static CertificatePolicyCatalogItem CabForumOrganizationValidated { get; } = new()
        {
            Code = "cabfOrganizationValidated",
            DisplayName = "CABF Organization Validated",
            Oid = CertificatePolicyObjectIdentifiers.CabForumOrganizationValidated.Id,
            Group = CabForumTlsGroup
        };

        public static CertificatePolicyCatalogItem CabForumIndividualValidated { get; } = new()
        {
            Code = "cabfIndividualValidated",
            DisplayName = "CABF Individual Validated",
            Oid = CertificatePolicyObjectIdentifiers.CabForumIndividualValidated.Id,
            Group = CabForumTlsGroup
        };

        public static CertificatePolicyCatalogItem CabForumOnionExtendedValidation { get; } = new()
        {
            Code = "cabfOnionExtendedValidation",
            DisplayName = "CABF .onion Extended Validation",
            Oid = CertificatePolicyObjectIdentifiers.CabForumOnionExtendedValidation.Id,
            Group = CabForumTlsGroup
        };

        public static CertificatePolicyCatalogItem CabForumExtendedValidationCodeSigning { get; } = new()
        {
            Code = "cabfExtendedValidationCodeSigning",
            DisplayName = "CABF Extended Validation Code Signing",
            Oid = CertificatePolicyObjectIdentifiers.CabForumExtendedValidationCodeSigning.Id,
            Group = CabForumCodeSigningGroup
        };

        public static CertificatePolicyCatalogItem CabForumCodeSigning { get; } = new()
        {
            Code = "cabfCodeSigning",
            DisplayName = "CABF Code Signing",
            Oid = CertificatePolicyObjectIdentifiers.CabForumCodeSigning.Id,
            Group = CabForumCodeSigningGroup
        };

        public static CertificatePolicyCatalogItem CabForumTimestamping { get; } = new()
        {
            Code = "cabfTimestamping",
            DisplayName = "CABF Timestamping",
            Oid = CertificatePolicyObjectIdentifiers.CabForumTimestamping.Id,
            Group = CabForumCodeSigningGroup
        };

        public static CertificatePolicyCatalogItem CabForumSmimeMailboxValidatedLegacy { get; } = new()
        {
            Code = "cabfSmimeMailboxValidatedLegacy",
            DisplayName = "CABF S/MIME Mailbox Validated Legacy",
            Oid = CertificatePolicyObjectIdentifiers.CabForumSmimeMailboxValidatedLegacy.Id,
            Group = CabForumSmimeGroup
        };

        public static CertificatePolicyCatalogItem CabForumSmimeMailboxValidatedMultipurpose { get; } = new()
        {
            Code = "cabfSmimeMailboxValidatedMultipurpose",
            DisplayName = "CABF S/MIME Mailbox Validated Multipurpose",
            Oid = CertificatePolicyObjectIdentifiers.CabForumSmimeMailboxValidatedMultipurpose.Id,
            Group = CabForumSmimeGroup
        };

        public static CertificatePolicyCatalogItem CabForumSmimeMailboxValidatedStrict { get; } = new()
        {
            Code = "cabfSmimeMailboxValidatedStrict",
            DisplayName = "CABF S/MIME Mailbox Validated Strict",
            Oid = CertificatePolicyObjectIdentifiers.CabForumSmimeMailboxValidatedStrict.Id,
            Group = CabForumSmimeGroup
        };

        public static CertificatePolicyCatalogItem CabForumSmimeOrganizationValidatedLegacy { get; } = new()
        {
            Code = "cabfSmimeOrganizationValidatedLegacy",
            DisplayName = "CABF S/MIME Organization Validated Legacy",
            Oid = CertificatePolicyObjectIdentifiers.CabForumSmimeOrganizationValidatedLegacy.Id,
            Group = CabForumSmimeGroup
        };

        public static CertificatePolicyCatalogItem CabForumSmimeOrganizationValidatedMultipurpose { get; } = new()
        {
            Code = "cabfSmimeOrganizationValidatedMultipurpose",
            DisplayName = "CABF S/MIME Organization Validated Multipurpose",
            Oid = CertificatePolicyObjectIdentifiers.CabForumSmimeOrganizationValidatedMultipurpose.Id,
            Group = CabForumSmimeGroup
        };

        public static CertificatePolicyCatalogItem CabForumSmimeOrganizationValidatedStrict { get; } = new()
        {
            Code = "cabfSmimeOrganizationValidatedStrict",
            DisplayName = "CABF S/MIME Organization Validated Strict",
            Oid = CertificatePolicyObjectIdentifiers.CabForumSmimeOrganizationValidatedStrict.Id,
            Group = CabForumSmimeGroup
        };

        public static CertificatePolicyCatalogItem CabForumSmimeSponsorValidatedLegacy { get; } = new()
        {
            Code = "cabfSmimeSponsorValidatedLegacy",
            DisplayName = "CABF S/MIME Sponsor Validated Legacy",
            Oid = CertificatePolicyObjectIdentifiers.CabForumSmimeSponsorValidatedLegacy.Id,
            Group = CabForumSmimeGroup
        };

        public static CertificatePolicyCatalogItem CabForumSmimeSponsorValidatedMultipurpose { get; } = new()
        {
            Code = "cabfSmimeSponsorValidatedMultipurpose",
            DisplayName = "CABF S/MIME Sponsor Validated Multipurpose",
            Oid = CertificatePolicyObjectIdentifiers.CabForumSmimeSponsorValidatedMultipurpose.Id,
            Group = CabForumSmimeGroup
        };

        public static CertificatePolicyCatalogItem CabForumSmimeSponsorValidatedStrict { get; } = new()
        {
            Code = "cabfSmimeSponsorValidatedStrict",
            DisplayName = "CABF S/MIME Sponsor Validated Strict",
            Oid = CertificatePolicyObjectIdentifiers.CabForumSmimeSponsorValidatedStrict.Id,
            Group = CabForumSmimeGroup
        };

        public static CertificatePolicyCatalogItem CabForumSmimeIndividualValidatedLegacy { get; } = new()
        {
            Code = "cabfSmimeIndividualValidatedLegacy",
            DisplayName = "CABF S/MIME Individual Validated Legacy",
            Oid = CertificatePolicyObjectIdentifiers.CabForumSmimeIndividualValidatedLegacy.Id,
            Group = CabForumSmimeGroup
        };

        public static CertificatePolicyCatalogItem CabForumSmimeIndividualValidatedMultipurpose { get; } = new()
        {
            Code = "cabfSmimeIndividualValidatedMultipurpose",
            DisplayName = "CABF S/MIME Individual Validated Multipurpose",
            Oid = CertificatePolicyObjectIdentifiers.CabForumSmimeIndividualValidatedMultipurpose.Id,
            Group = CabForumSmimeGroup
        };

        public static CertificatePolicyCatalogItem CabForumSmimeIndividualValidatedStrict { get; } = new()
        {
            Code = "cabfSmimeIndividualValidatedStrict",
            DisplayName = "CABF S/MIME Individual Validated Strict",
            Oid = CertificatePolicyObjectIdentifiers.CabForumSmimeIndividualValidatedStrict.Id,
            Group = CabForumSmimeGroup
        };

        public static CertificatePolicyCatalogItem EtsiNormalizedCertificatePolicy { get; } = new()
        {
            Code = "etsiNcp",
            DisplayName = "ETSI NCP",
            Oid = CertificatePolicyObjectIdentifiers.EtsiNormalizedCertificatePolicy.Id,
            Group = EtsiEn3194111Group
        };

        public static CertificatePolicyCatalogItem EtsiNormalizedCertificatePolicyPlus { get; } = new()
        {
            Code = "etsiNcpPlus",
            DisplayName = "ETSI NCP+",
            Oid = CertificatePolicyObjectIdentifiers.EtsiNormalizedCertificatePolicyPlus.Id,
            Group = EtsiEn3194111Group
        };

        public static CertificatePolicyCatalogItem EtsiLightweightCertificatePolicy { get; } = new()
        {
            Code = "etsiLcp",
            DisplayName = "ETSI LCP",
            Oid = CertificatePolicyObjectIdentifiers.EtsiLightweightCertificatePolicy.Id,
            Group = EtsiEn3194111Group
        };

        public static CertificatePolicyCatalogItem EtsiExtendedValidationCertificatePolicy { get; } = new()
        {
            Code = "etsiEvcp",
            DisplayName = "ETSI EVCP",
            Oid = CertificatePolicyObjectIdentifiers.EtsiExtendedValidationCertificatePolicy.Id,
            Group = EtsiEn3194111Group
        };

        public static CertificatePolicyCatalogItem EtsiDomainValidationCertificatePolicy { get; } = new()
        {
            Code = "etsiDvcp",
            DisplayName = "ETSI DVCP",
            Oid = CertificatePolicyObjectIdentifiers.EtsiDomainValidationCertificatePolicy.Id,
            Group = EtsiEn3194111Group
        };

        public static CertificatePolicyCatalogItem EtsiOrganizationalValidationCertificatePolicy { get; } = new()
        {
            Code = "etsiOvcp",
            DisplayName = "ETSI OVCP",
            Oid = CertificatePolicyObjectIdentifiers.EtsiOrganizationalValidationCertificatePolicy.Id,
            Group = EtsiEn3194111Group
        };

        public static CertificatePolicyCatalogItem EtsiIndividualValidationCertificatePolicy { get; } = new()
        {
            Code = "etsiIvcp",
            DisplayName = "ETSI IVCP",
            Oid = CertificatePolicyObjectIdentifiers.EtsiIndividualValidationCertificatePolicy.Id,
            Group = EtsiEn3194111Group
        };

        public static CertificatePolicyCatalogItem EtsiQcpNaturalPerson { get; } = new()
        {
            Code = "etsiQcpNaturalPerson",
            DisplayName = "ETSI QCP-n",
            Oid = CertificatePolicyObjectIdentifiers.EtsiQcpNaturalPerson.Id,
            Group = EtsiEn3194112Group
        };

        public static CertificatePolicyCatalogItem EtsiQcpLegalPerson { get; } = new()
        {
            Code = "etsiQcpLegalPerson",
            DisplayName = "ETSI QCP-l",
            Oid = CertificatePolicyObjectIdentifiers.EtsiQcpLegalPerson.Id,
            Group = EtsiEn3194112Group
        };

        public static CertificatePolicyCatalogItem EtsiQcpNaturalPersonQscd { get; } = new()
        {
            Code = "etsiQcpNaturalPersonQscd",
            DisplayName = "ETSI QCP-n-qscd",
            Oid = CertificatePolicyObjectIdentifiers.EtsiQcpNaturalPersonQscd.Id,
            Group = EtsiEn3194112Group
        };

        public static CertificatePolicyCatalogItem EtsiQcpLegalPersonQscd { get; } = new()
        {
            Code = "etsiQcpLegalPersonQscd",
            DisplayName = "ETSI QCP-l-qscd",
            Oid = CertificatePolicyObjectIdentifiers.EtsiQcpLegalPersonQscd.Id,
            Group = EtsiEn3194112Group
        };

        public static CertificatePolicyCatalogItem EtsiQualifiedEvWebsiteAuthentication { get; } = new()
        {
            Code = "etsiQevcpW",
            DisplayName = "ETSI QEVCP-w",
            Oid = CertificatePolicyObjectIdentifiers.EtsiQualifiedEvWebsiteAuthentication.Id,
            Group = EtsiEn3194112Group
        };

        public static CertificatePolicyCatalogItem EtsiQualifiedNormalizedWebsiteAuthentication { get; } = new()
        {
            Code = "etsiQncpW",
            DisplayName = "ETSI QNCP-w",
            Oid = CertificatePolicyObjectIdentifiers.EtsiQualifiedNormalizedWebsiteAuthentication.Id,
            Group = EtsiEn3194112Group
        };

        public static CertificatePolicyCatalogItem EtsiQualifiedNormalizedWebsiteAuthenticationGeneral { get; } = new()
        {
            Code = "etsiQncpWGen",
            DisplayName = "ETSI QNCP-w-gen",
            Oid = CertificatePolicyObjectIdentifiers.EtsiQualifiedNormalizedWebsiteAuthenticationGeneral.Id,
            Group = EtsiEn3194112Group
        };

        public static CertificatePolicyCatalogItem EtsiPsd2QualifiedWebsiteAuthentication { get; } = new()
        {
            Code = "etsiPsd2QcpW",
            DisplayName = "ETSI PSD2 QCP-w-psd2",
            Oid = CertificatePolicyObjectIdentifiers.EtsiPsd2QualifiedWebsiteAuthentication.Id,
            Group = EtsiPsd2Group
        };

        public static IReadOnlyList<CertificatePolicyCatalogItem> All { get; } =
        [
            AnyPolicy,

        CabForumExtendedValidation,
        CabForumDomainValidated,
        CabForumOrganizationValidated,
        CabForumIndividualValidated,
        CabForumOnionExtendedValidation,

        CabForumExtendedValidationCodeSigning,
        CabForumCodeSigning,
        CabForumTimestamping,

        CabForumSmimeMailboxValidatedLegacy,
        CabForumSmimeMailboxValidatedMultipurpose,
        CabForumSmimeMailboxValidatedStrict,
        CabForumSmimeOrganizationValidatedLegacy,
        CabForumSmimeOrganizationValidatedMultipurpose,
        CabForumSmimeOrganizationValidatedStrict,
        CabForumSmimeSponsorValidatedLegacy,
        CabForumSmimeSponsorValidatedMultipurpose,
        CabForumSmimeSponsorValidatedStrict,
        CabForumSmimeIndividualValidatedLegacy,
        CabForumSmimeIndividualValidatedMultipurpose,
        CabForumSmimeIndividualValidatedStrict,

        EtsiNormalizedCertificatePolicy,
        EtsiNormalizedCertificatePolicyPlus,
        EtsiLightweightCertificatePolicy,
        EtsiExtendedValidationCertificatePolicy,
        EtsiDomainValidationCertificatePolicy,
        EtsiOrganizationalValidationCertificatePolicy,
        EtsiIndividualValidationCertificatePolicy,

        EtsiQcpNaturalPerson,
        EtsiQcpLegalPerson,
        EtsiQcpNaturalPersonQscd,
        EtsiQcpLegalPersonQscd,
        EtsiQualifiedEvWebsiteAuthentication,
        EtsiQualifiedNormalizedWebsiteAuthentication,
        EtsiQualifiedNormalizedWebsiteAuthenticationGeneral,

        EtsiPsd2QualifiedWebsiteAuthentication
        ];

        public static CertificatePolicyCatalogItem CreateCustom(string oid)
        {
            return new CertificatePolicyCatalogItem
            {
                Code = oid,
                DisplayName = $"Custom policy OID: {oid}",
                Oid = oid,
                Group = CustomGroup
            };
        }
    }
}