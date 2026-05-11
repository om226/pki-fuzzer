using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Constants.Oid;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Constants.Certificates
{
    public static class X509ExtensionCatalog
    {
        public const string BasicConstraintsCode = "basicConstraints";
        public const string KeyUsageCode = "keyUsage";
        public const string ExtendedKeyUsageCode = "extendedKeyUsage";
        public const string SubjectAlternativeNameCode = "subjectAlternativeName";
        public const string SubjectKeyIdentifierCode = "subjectKeyIdentifier";
        public const string AuthorityKeyIdentifierCode = "authorityKeyIdentifier";
        public const string CrlDistributionPointsCode = "crlDistributionPoints";
        public const string AuthorityInformationAccessCode = "authorityInformationAccess";
        public const string CertificatePoliciesCode = "certificatePolicies";
        public const string NameConstraintsCode = "nameConstraints";
        public const string PolicyMappingsCode = "policyMappings";
        public const string PolicyConstraintsCode = "policyConstraints";
        public const string InhibitAnyPolicyCode = "inhibitAnyPolicy";
        public const string FreshestCrlCode = "freshestCrl";
        public const string SubjectDirectoryAttributesCode = "subjectDirectoryAttributes";
        public const string PrivateKeyUsagePeriodCode = "privateKeyUsagePeriod";
        public const string IssuerAlternativeNameCode = "issuerAlternativeName";
        public const string CtPrecertificatePoisonCode = "ctPrecertificatePoison";
        public const string SignedCertificateTimestampListCode = "signedCertificateTimestampList";
        public const string CabfOrganizationIdentifierCode = "cabfOrganizationIdentifier";
        public const string CustomExtensionCode = "customExtension";

        private const string CommonGroupName = "Common";
        private const string PolicyGroupName = "Policy";
        private const string AdvancedGroupName = "Advanced";
        private const string CTGroupName = "Certificate Transparency";
        private const string CabForumGroupName = "CA/B Forum";

        public static X509ExtensionCatalogItem BasicConstraints { get; } = new()
        {
            Code = BasicConstraintsCode,
            Oid = X509Extensions.BasicConstraints.Id,
            DisplayName = ExtensionsNames.BasicConstraints,
            Group = CommonGroupName,
            Description = "Defines whether the certificate is a CA certificate and optionally sets the maximum certification path length."
        };

        public static X509ExtensionCatalogItem KeyUsage { get; } = new()
        {
            Code = KeyUsageCode,
            Oid = X509Extensions.KeyUsage.Id,
            DisplayName = ExtensionsNames.KeyUsage,
            Group = CommonGroupName,
            Description = "Defines the intended cryptographic operations for the certificate public key."
        };

        public static X509ExtensionCatalogItem ExtendedKeyUsage { get; } = new()
        {
            Code = ExtendedKeyUsageCode,
            Oid = X509Extensions.ExtendedKeyUsage.Id,
            DisplayName = ExtensionsNames.ExtendedKeyUsage,
            Group = CommonGroupName,
            Description = "Restricts the certificate public key to one or more extended purposes such as TLS server authentication, " +
            "TLS client authentication, code signing, OCSP signing, or custom usages."
        };

        public static X509ExtensionCatalogItem SubjectAlternativeName { get; } = new()
        {
            Code = SubjectAlternativeNameCode,
            Oid = X509Extensions.SubjectAlternativeName.Id,
            DisplayName = ExtensionsNames.SubjectAlternativeName,
            Group = CommonGroupName,
            Description = "Adds alternative subject identities such as DNS names, IP addresses, email addresses, URIs, directory names, registered IDs, or otherName values."
        };

        public static X509ExtensionCatalogItem SubjectKeyIdentifier { get; } = new()
        {
            Code = SubjectKeyIdentifierCode,
            Oid = X509Extensions.SubjectKeyIdentifier.Id,
            DisplayName = "Subject Key Identifier",
            Group = CommonGroupName,
            Description = "Identifies the subject public key, usually derived from the subject public key BIT STRING."
        };

        public static X509ExtensionCatalogItem AuthorityKeyIdentifier { get; } = new()
        {
            Code = AuthorityKeyIdentifierCode,
            Oid = X509Extensions.AuthorityKeyIdentifier.Id,
            DisplayName = ExtensionsNames.AuthorityKeyIdentifier,
            Group = CommonGroupName,
            Description = "Identifies the public key corresponding to the private key used to sign the certificate."
        };

        public static X509ExtensionCatalogItem CrlDistributionPoints { get; } = new()
        {
            Code = CrlDistributionPointsCode,
            Oid = X509Extensions.CrlDistributionPoints.Id,
            DisplayName = ExtensionsNames.CrlDistributionPoints,
            Group = CommonGroupName,
            Description = "Specifies how to obtain the CRL for the certificate, including the distribution point URI and optional CRL issuer information."
        };

        public static X509ExtensionCatalogItem AuthorityInformationAccess { get; } = new()
        {
            Code = AuthorityInformationAccessCode,
            Oid = X509Extensions.AuthorityInfoAccess.Id,
            DisplayName = ExtensionsNames.AuthorityInformationAccess,
            Group = CommonGroupName,
            Description = "Contains access methods such as OCSP responder locations and CA Issuers certificate URLs."
        };

        public static X509ExtensionCatalogItem CertificatePolicies { get; } = new()
        {
            Code = CertificatePoliciesCode,
            Oid = X509Extensions.CertificatePolicies.Id,
            DisplayName = "Certificate Policies",
            Group = PolicyGroupName,
            Description = "Contains certificate policy OIDs and optional CPS URI or UserNotice qualifiers."
        };

        public static X509ExtensionCatalogItem NameConstraints { get; } = new()
        {
            Code = NameConstraintsCode, 
            Oid = X509Extensions.NameConstraints.Id,
            DisplayName = ExtensionsNames.NameConstraints,
            Group = PolicyGroupName,
            Description = "Restricts the namespace for certificates issued below a CA by defining permitted and excluded name subtrees."
        };

        public static X509ExtensionCatalogItem PolicyMappings { get; } = new()
        {
            Code = PolicyMappingsCode,
            Oid = X509Extensions.PolicyMappings.Id,
            DisplayName = ExtensionsNames.PolicyMappings,
            Group = PolicyGroupName,
            Description = "Maps issuer domain policy OIDs to subject domain policy OIDs."
        };

        public static X509ExtensionCatalogItem PolicyConstraints { get; } = new()
        {
            Code = PolicyConstraintsCode,
            Oid = X509Extensions.PolicyConstraints.Id,
            DisplayName = ExtensionsNames.PolicyConstraints,
            Group = PolicyGroupName,
            Description = "Constrains certificate policy processing by requiring explicit policies or inhibiting policy mappings."
        };

        public static X509ExtensionCatalogItem InhibitAnyPolicy { get; } = new()
        {
            Code = InhibitAnyPolicyCode,
            Oid = X509Extensions.InhibitAnyPolicy.Id,
            DisplayName = ExtensionsNames.InhibitAnyPolicy,
            Group = PolicyGroupName,
            Description = "Controls how many additional certificates may appear in the certification path before anyPolicy is no longer accepted."
        };

        public static X509ExtensionCatalogItem FreshestCrl { get; } = new()
        {
            Code = FreshestCrlCode,
            Oid = X509Extensions.FreshestCrl.Id,
            DisplayName = ExtensionsNames.FreshestCrl,
            Group = AdvancedGroupName,
            Description = "Specifies where delta CRLs can be obtained. The extension has the same CRLDistPoint syntax as CRL Distribution Points, but it is used for delta CRL distribution points."
        };

        public static X509ExtensionCatalogItem SubjectDirectoryAttributes { get; } = new()
        {
            Code = SubjectDirectoryAttributesCode,
            Oid = "2.5.29.9",
            DisplayName = ExtensionsNames.SubjectDirectoryAttributes,
            Group = AdvancedGroupName,
            Description = "Adds additional directory attributes for the subject, such as professional qualification, authorization identifier, domain or competent authority."
        };

        public static X509ExtensionCatalogItem PrivateKeyUsagePeriod { get; } = new()
        {
            Code = PrivateKeyUsagePeriodCode,
            Oid = X509Extensions.PrivateKeyUsagePeriod.Id,
            DisplayName = ExtensionsNames.PrivateKeyUsagePeriod,
            Group = AdvancedGroupName,
            Description = "Defines the intended usage period of the certificate subject private key using optional notBefore and notAfter values."
        };

        public static X509ExtensionCatalogItem IssuerAlternativeName { get; } = new()
        {
            Code = IssuerAlternativeNameCode,
            Oid = X509Extensions.IssuerAlternativeName.Id,
            DisplayName = ExtensionsNames.IssuerAlternativeName,
            Group = AdvancedGroupName,
            Description = "Adds alternative names for the certificate issuer, using the same GeneralNames structure as Subject Alternative Name."
        };

        public static X509ExtensionCatalogItem CtPrecertificatePoison { get; } = new()
        {
            Code = CtPrecertificatePoisonCode,
            Oid = CertificateTransparencyObjectIdentifiers.PrecertificatePoison.Id,
            DisplayName = ExtensionsNames.CtPrecertificatePoison,
            Group = CTGroupName,
            Description = "Marks a Certificate Transparency precertificate as non-validatable by standard X.509 clients. The valid extension value is ASN.1 NULL encoded as DER 05 00."
        };

        public static X509ExtensionCatalogItem SignedCertificateTimestampList { get; } = new()
        {
            Code = SignedCertificateTimestampListCode,
            Oid = CertificateTransparencyObjectIdentifiers.SctListExtension.Id,
            DisplayName = ExtensionsNames.SignedCertificateTimestampList,
            Group = CTGroupName,
            Description = "Embeds a TLS-encoded SignedCertificateTimestampList for Certificate Transparency testing."
        };

        public static X509ExtensionCatalogItem CabfOrganizationIdentifier { get; } = new()
        {
            Code = CabfOrganizationIdentifierCode,
            Oid = CabForumObjectIdentifiers.CabFOrganizationIdentifier.Id,
            DisplayName = ExtensionsNames.CabfOrganizationIdentifier,
            Group = CabForumGroupName,
            Description = "Contains a CA/B Forum registration reference for a legal entity, used with EV organizationIdentifier."
        };

        public static X509ExtensionCatalogItem CustomExtension { get; } = new()
        {
            Code = CustomExtensionCode,
            Oid = "custom",
            DisplayName = ExtensionsNames.CustomExtension,
            Group = AdvancedGroupName,
            Description = "Adds a user-defined X.509 extension using a custom OID and either raw encoded extension value bytes or an ASN.1 structure encoded as DER."
        };

        public static IReadOnlyList<X509ExtensionCatalogItem> All { get; } =
        [
            BasicConstraints,
            KeyUsage,
            ExtendedKeyUsage,
            SubjectAlternativeName,
            SubjectKeyIdentifier,
            AuthorityKeyIdentifier,
            CrlDistributionPoints,
            AuthorityInformationAccess,
            CertificatePolicies,
            NameConstraints,
            PolicyMappings,
            PolicyConstraints,
            InhibitAnyPolicy,
            FreshestCrl,
            SubjectDirectoryAttributes,
            PrivateKeyUsagePeriod,
            IssuerAlternativeName,
            CtPrecertificatePoison,
            SignedCertificateTimestampList,
            CabfOrganizationIdentifier,
            CustomExtension
        ];

        public static X509ExtensionCatalogItem GetByCode(string code)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(code);

            return All.FirstOrDefault(item =>
                       string.Equals(item.Code, code, StringComparison.OrdinalIgnoreCase))
                   ?? throw new ArgumentOutOfRangeException(
                       nameof(code),
                       code,
                       $"Unsupported X.509 extension code '{code}'.");
        }

        public static X509ExtensionCatalogItem GetByOid(string oid)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(oid);

            return All.FirstOrDefault(item =>
                       string.Equals(item.Oid, oid, StringComparison.OrdinalIgnoreCase))
                   ?? throw new ArgumentOutOfRangeException(
                       nameof(oid),
                       oid,
                       $"Unsupported X.509 extension OID '{oid}'.");
        }
    }
}
