namespace PkiFuzzer.Core.Constants.Oid
{
    using Org.BouncyCastle.Asn1;

    public static class CertificatePolicyObjectIdentifiers
    {
        /// <summary>
        /// RFC 5280 / X.509 anyPolicy certificate policy identifier.
        /// </summary>
        public static readonly DerObjectIdentifier AnyPolicy = new("2.5.29.32.0");

        /// <summary>
        /// CA/Browser Forum root arc.
        /// </summary>
        public static readonly DerObjectIdentifier CabForum = new("2.23.140");

        /// <summary>
        /// CA/Browser Forum certificate policies arc.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumCertificatePolicies = new("2.23.140.1");

        /// <summary>
        /// CA/Browser Forum Extended Validation TLS certificate policy.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumExtendedValidation = new("2.23.140.1.1");

        /// <summary>
        /// CA/Browser Forum TLS Baseline Requirements certificate policies arc.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumTlsBaselineRequirements = new("2.23.140.1.2");

        /// <summary>
        /// CA/Browser Forum Domain Validated TLS certificate policy.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumDomainValidated = new("2.23.140.1.2.1");

        /// <summary>
        /// CA/Browser Forum Organization Validated TLS certificate policy.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumOrganizationValidated = new("2.23.140.1.2.2");

        /// <summary>
        /// CA/Browser Forum Individual Validated TLS certificate policy.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumIndividualValidated = new("2.23.140.1.2.3");

        /// <summary>
        /// CA/Browser Forum Extended Validation Code Signing certificate policy.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumExtendedValidationCodeSigning = new("2.23.140.1.3");

        /// <summary>
        /// CA/Browser Forum Code Signing Baseline Requirements certificate policy.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumCodeSigning = new("2.23.140.1.4.1");

        /// <summary>
        /// CA/Browser Forum Timestamping certificate policy under the Code Signing Baseline Requirements.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumTimestamping = new("2.23.140.1.4.2");

        /// <summary>
        /// CA/Browser Forum S/MIME Baseline Requirements certificate policies arc.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumSmime = new("2.23.140.1.5");

        /// <summary>
        /// CA/Browser Forum S/MIME Mailbox Validated Legacy certificate policy.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumSmimeMailboxValidatedLegacy = new("2.23.140.1.5.1.1");

        /// <summary>
        /// CA/Browser Forum S/MIME Mailbox Validated Multipurpose certificate policy.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumSmimeMailboxValidatedMultipurpose = new("2.23.140.1.5.1.2");

        /// <summary>
        /// CA/Browser Forum S/MIME Mailbox Validated Strict certificate policy.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumSmimeMailboxValidatedStrict = new("2.23.140.1.5.1.3");

        /// <summary>
        /// CA/Browser Forum S/MIME Organization Validated Legacy certificate policy.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumSmimeOrganizationValidatedLegacy = new("2.23.140.1.5.2.1");

        /// <summary>
        /// CA/Browser Forum S/MIME Organization Validated Multipurpose certificate policy.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumSmimeOrganizationValidatedMultipurpose = new("2.23.140.1.5.2.2");

        /// <summary>
        /// CA/Browser Forum S/MIME Organization Validated Strict certificate policy.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumSmimeOrganizationValidatedStrict = new("2.23.140.1.5.2.3");

        /// <summary>
        /// CA/Browser Forum S/MIME Sponsor Validated Legacy certificate policy.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumSmimeSponsorValidatedLegacy = new("2.23.140.1.5.3.1");

        /// <summary>
        /// CA/Browser Forum S/MIME Sponsor Validated Multipurpose certificate policy.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumSmimeSponsorValidatedMultipurpose = new("2.23.140.1.5.3.2");

        /// <summary>
        /// CA/Browser Forum S/MIME Sponsor Validated Strict certificate policy.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumSmimeSponsorValidatedStrict = new("2.23.140.1.5.3.3");

        /// <summary>
        /// CA/Browser Forum S/MIME Individual Validated Legacy certificate policy.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumSmimeIndividualValidatedLegacy = new("2.23.140.1.5.4.1");

        /// <summary>
        /// CA/Browser Forum S/MIME Individual Validated Multipurpose certificate policy.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumSmimeIndividualValidatedMultipurpose = new("2.23.140.1.5.4.2");

        /// <summary>
        /// CA/Browser Forum S/MIME Individual Validated Strict certificate policy.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumSmimeIndividualValidatedStrict = new("2.23.140.1.5.4.3");

        /// <summary>
        /// CA/Browser Forum EV policy for .onion TLS certificates.
        /// </summary>
        public static readonly DerObjectIdentifier CabForumOnionExtendedValidation = new("2.23.140.1.31");

        /// <summary>
        /// ETSI other certificate policies arc.
        /// </summary>
        public static readonly DerObjectIdentifier EtsiOtherCertificatePolicies = new("0.4.0.2042");

        /// <summary>
        /// ETSI EN 319 411-1 Normalized Certificate Policy.
        /// </summary>
        public static readonly DerObjectIdentifier EtsiNormalizedCertificatePolicy = new("0.4.0.2042.1.1");

        /// <summary>
        /// ETSI EN 319 411-1 Normalized Certificate Policy requiring a secure cryptographic device.
        /// </summary>
        public static readonly DerObjectIdentifier EtsiNormalizedCertificatePolicyPlus = new("0.4.0.2042.1.2");

        /// <summary>
        /// ETSI EN 319 411-1 Lightweight Certificate Policy.
        /// </summary>
        public static readonly DerObjectIdentifier EtsiLightweightCertificatePolicy = new("0.4.0.2042.1.3");

        /// <summary>
        /// ETSI EN 319 411-1 Extended Validation Certificate Policy.
        /// </summary>
        public static readonly DerObjectIdentifier EtsiExtendedValidationCertificatePolicy = new("0.4.0.2042.1.4");

        /// <summary>
        /// ETSI EN 319 411-1 Domain Validation Certificate Policy.
        /// </summary>
        public static readonly DerObjectIdentifier EtsiDomainValidationCertificatePolicy = new("0.4.0.2042.1.6");

        /// <summary>
        /// ETSI EN 319 411-1 Organizational Validation Certificate Policy.
        /// </summary>
        public static readonly DerObjectIdentifier EtsiOrganizationalValidationCertificatePolicy = new("0.4.0.2042.1.7");

        /// <summary>
        /// ETSI EN 319 411-1 Individual Validation Certificate Policy.
        /// </summary>
        public static readonly DerObjectIdentifier EtsiIndividualValidationCertificatePolicy = new("0.4.0.2042.1.8");

        /// <summary>
        /// ETSI EU qualified certificate policies arc.
        /// </summary>
        public static readonly DerObjectIdentifier EtsiQualifiedCertificatePolicies = new("0.4.0.194112");

        /// <summary>
        /// ETSI EN 319 411-2 QCP-n: EU qualified certificate policy for natural persons.
        /// </summary>
        public static readonly DerObjectIdentifier EtsiQcpNaturalPerson = new("0.4.0.194112.1.0");

        /// <summary>
        /// ETSI EN 319 411-2 QCP-l: EU qualified certificate policy for legal persons.
        /// </summary>
        public static readonly DerObjectIdentifier EtsiQcpLegalPerson = new("0.4.0.194112.1.1");

        /// <summary>
        /// ETSI EN 319 411-2 QCP-n-qscd: EU qualified certificate policy for natural persons with QSCD.
        /// </summary>
        public static readonly DerObjectIdentifier EtsiQcpNaturalPersonQscd = new("0.4.0.194112.1.2");

        /// <summary>
        /// ETSI EN 319 411-2 QCP-l-qscd: EU qualified certificate policy for legal persons with QSCD.
        /// </summary>
        public static readonly DerObjectIdentifier EtsiQcpLegalPersonQscd = new("0.4.0.194112.1.3");

        /// <summary>
        /// ETSI EN 319 411-2 QEVCP-w: EU qualified website authentication certificate policy based on EVCP.
        /// </summary>
        public static readonly DerObjectIdentifier EtsiQualifiedEvWebsiteAuthentication = new("0.4.0.194112.1.4");

        /// <summary>
        /// ETSI EN 319 411-2 QNCP-w: EU qualified website authentication certificate policy based on NCP and OVCP or IVCP.
        /// </summary>
        public static readonly DerObjectIdentifier EtsiQualifiedNormalizedWebsiteAuthentication = new("0.4.0.194112.1.5");

        /// <summary>
        /// ETSI EN 319 411-2 QNCP-w-gen: EU qualified website authentication certificate policy based on NCP and WEB requirements.
        /// </summary>
        public static readonly DerObjectIdentifier EtsiQualifiedNormalizedWebsiteAuthenticationGeneral = new("0.4.0.194112.1.6");

        /// <summary>
        /// ETSI TS 119 495 QCP-w-psd2: EU PSD2 qualified website authentication certificate policy.
        /// </summary>
        public static readonly DerObjectIdentifier EtsiPsd2QualifiedWebsiteAuthentication = new("0.4.0.19495.3.1");
    }
}
