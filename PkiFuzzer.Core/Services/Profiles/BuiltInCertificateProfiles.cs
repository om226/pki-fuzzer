using System.Text.Json.Nodes;
using PkiFuzzer.Core.Constants.Certificates;
using PkiFuzzer.Core.Constants.Crypto;
using PkiFuzzer.Core.Constants.Oid;
using PkiFuzzer.Core.Constants.Profiles;
using PkiFuzzer.Core.Models.Profiles;

namespace PkiFuzzer.Core.Services.Profiles
{
    internal static class BuiltInCertificateProfiles
    {
        private const string DefaultCaSignedOutputMode = "CaSignedCertificate";
        private const string Rfc5280Category = "RFC5280";
        private const string CommonName = "www.example.test";

        public static IReadOnlyList<CertificateProfileDefinition> CreateAll() =>
        [
            CreateRfc5280RootCa(),
            CreateRfc5280SubordinateCa(),
            CreateRfc5280TlsServer(),
            CreateRfc5280ClientAuth(),
            CreateCabfTlsDv(),
            CreateCabfTlsOv(),
            CreateCabfTlsEv(),
            CreateOcspResponder(),
            CreateCodeSigningBasic()
        ];

        public static CertificateProfileDefinition CreateTemplateProfile()
        {
            CertificateProfileDefinition profile = CreateRfc5280TlsServer();
            profile.ProfileCode = "custom-profile-code";
            profile.ProfileVersion = "1.0.0";
            profile.DisplayName = "Custom Certificate Profile";
            profile.Description = "Edit this template and import it as a custom certificate profile.";
            profile.Category = "Custom";
            return profile;
        }

        private static CertificateProfileDefinition CreateRfc5280RootCa() => new()
        {
            ProfileCode = CertificateProfileCodes.Rfc5280RootCa,
            DisplayName = "RFC 5280 Root CA",
            Description = "Generic self-signed root CA profile.",
            Category = Rfc5280Category,
            Standards = [Rfc5280("4.2")],
            Output = new() { GenerateCsr = true, GenerateCertificate = true, DefaultOutputMode = "SelfSignedCertificate" },
            Key = DefaultCaKey(),
            Validity = new() { DefaultDays = 3650 },
            Subject = Subject("PkiFuzzer Test Root CA"),
            Extensions =
            [
                BasicConstraints(true, true, true, 1),
                KeyUsage(true, keyCertSign: true, crlSign: true),
                SubjectKeyIdentifier(false),
                AuthorityKeyIdentifier(false)
            ],
            Ui = Ui("CA", Rfc5280Category, "Root")
        };

        private static CertificateProfileDefinition CreateRfc5280SubordinateCa() => new()
        {
            ProfileCode = CertificateProfileCodes.Rfc5280SubordinateCa,
            DisplayName = "RFC 5280 Subordinate CA",
            Description = "Generic subordinate CA profile.",
            Category = Rfc5280Category,
            Standards = [Rfc5280("4.2")],
            Output = new() { GenerateCsr = true, GenerateCertificate = true, DefaultOutputMode = DefaultCaSignedOutputMode },
            Key = DefaultCaKey(),
            Validity = new() { DefaultDays = 1825 },
            Subject = Subject("PkiFuzzer Test Subordinate CA"),
            Extensions =
            [
                BasicConstraints(true, true, true, 0),
                KeyUsage(true, keyCertSign: true, crlSign: true),
                SubjectKeyIdentifier(false),
                AuthorityKeyIdentifier(false)
            ],
            Ui = Ui("CA", Rfc5280Category, "Subordinate")
        };

        private static CertificateProfileDefinition CreateRfc5280TlsServer() => new()
        {
            ProfileCode = CertificateProfileCodes.Rfc5280TlsServer,
            DisplayName = "RFC 5280 TLS Server",
            Description = "Generic TLS server end-entity profile.",
            Category = Rfc5280Category,
            Standards = [Rfc5280("4.2")],
            Output = new() { GenerateCsr = true, GenerateCertificate = true, DefaultOutputMode = DefaultCaSignedOutputMode },
            Key = DefaultSubscriberKey(),
            Validity = new() { DefaultDays = 397 },
            Subject = Subject(CommonName),
            Extensions =
            [
                BasicConstraints(true, false),
                KeyUsage(true, digitalSignature: true, keyEncipherment: true),
                ExtendedKeyUsage(false, "serverAuth"),
                SubjectAlternativeName(false, true, [new("DnsName", CommonName)]),
                SubjectKeyIdentifier(false),
                AuthorityKeyIdentifier(false)
            ],
            Ui = Ui("TLS", "Server", Rfc5280Category)
        };

        private static CertificateProfileDefinition CreateRfc5280ClientAuth() => new()
        {
            ProfileCode = CertificateProfileCodes.Rfc5280ClientAuth,
            DisplayName = "RFC 5280 Client Authentication",
            Description = "Generic TLS client authentication profile.",
            Category = "RFC 5280",
            Standards = [Rfc5280("4.2")],
            Output = new() { GenerateCsr = true, GenerateCertificate = true, DefaultOutputMode = DefaultCaSignedOutputMode },
            Key = DefaultSubscriberKey(),
            Validity = new() { DefaultDays = 397 },
            Subject = Subject("PkiFuzzer Client"),
            Extensions =
            [
                BasicConstraints(true, false),
                KeyUsage(true, digitalSignature: true),
                ExtendedKeyUsage(false, "clientAuth"),
                SubjectKeyIdentifier(false),
                AuthorityKeyIdentifier(false)
            ],
            Ui = Ui("TLS", "Client", Rfc5280Category)
        };

        private static CertificateProfileDefinition CreateCabfTlsDv() => CreateCabfTlsSubscriber(
            CertificateProfileCodes.CabfTlsDv,
            "CAB Forum TLS DV Subscriber Template",
            CertificatePolicyObjectIdentifiers.CabForumDomainValidated.Id,
            "CABF DV");

        private static CertificateProfileDefinition CreateCabfTlsOv() => CreateCabfTlsSubscriber(
            CertificateProfileCodes.CabfTlsOv,
            "CAB Forum TLS OV Subscriber Template",
            CertificatePolicyObjectIdentifiers.CabForumOrganizationValidated.Id,
            "CABF OV");

        private static CertificateProfileDefinition CreateCabfTlsEv() => CreateCabfTlsSubscriber(
            CertificateProfileCodes.CabfTlsEv,
            "CAB Forum TLS EV Subscriber Template",
            CertificatePolicyObjectIdentifiers.CabForumExtendedValidation.Id,
            "CABF EV");

        private static CertificateProfileDefinition CreateCabfTlsSubscriber(string code, string name, string policyOid, string label) => new()
        {
            ProfileCode = code,
            DisplayName = name,
            Description = "CAB Forum TLS subscriber profile intended as a starting point for fuzzing and profile validation.",
            Category = "CAB Forum",
            Standards = [CabfTlsBr("7.1"), Rfc5280("4.2")],
            Output = new() { GenerateCsr = true, GenerateCertificate = true, DefaultOutputMode = DefaultCaSignedOutputMode },
            Key = DefaultSubscriberKey(),
            Validity = new() { DefaultDays = 90, MaximumDays = 200 },
            Subject = Subject(CommonName),
            Extensions =
            [
                BasicConstraints(true, false),
                KeyUsage(true, digitalSignature: true, keyEncipherment: true),
                ExtendedKeyUsage(false, "serverAuth"),
                SubjectAlternativeName(false, true, [new("DnsName", CommonName)]),
                CertificatePolicies(false, policyOid, label),
                SubjectKeyIdentifier(false),
                AuthorityKeyIdentifier(false)
            ],
            Ui = Ui("TLS", "CABF", "Subscriber")
        };

        private static CertificateProfileDefinition CreateOcspResponder() => new()
        {
            ProfileCode = CertificateProfileCodes.OcspResponder,
            DisplayName = "OCSP Responder",
            Description = "Generic OCSP responder signing certificate profile.",
            Category = "RFC 5280",
            Standards = [Rfc5280("4.2")],
            Output = new() { GenerateCsr = true, GenerateCertificate = true, DefaultOutputMode = DefaultCaSignedOutputMode },
            Key = DefaultSubscriberKey(),
            Validity = new() { DefaultDays = 365 },
            Subject = Subject("PkiFuzzer OCSP Responder"),
            Extensions =
            [
                BasicConstraints(true, false),
                KeyUsage(true, digitalSignature: true),
                ExtendedKeyUsage(false, "ocspSigning"),
                SubjectKeyIdentifier(false),
                AuthorityKeyIdentifier(false)
            ],
            Ui = Ui("OCSP", "Responder", Rfc5280Category)
        };

        private static CertificateProfileDefinition CreateCodeSigningBasic() => new()
        {
            ProfileCode = CertificateProfileCodes.CodeSigningBasic,
            DisplayName = "Basic Code Signing",
            Description = "Generic code signing end-entity profile.",
            Category = "Generic",
            Standards = [Rfc5280("4.2")],
            Output = new() { GenerateCsr = true, GenerateCertificate = true, DefaultOutputMode = DefaultCaSignedOutputMode },
            Key = DefaultSubscriberKey(),
            Validity = new() { DefaultDays = 397 },
            Subject = Subject("PkiFuzzer Code Signing"),
            Extensions =
            [
                BasicConstraints(true, false),
                KeyUsage(true, digitalSignature: true),
                ExtendedKeyUsage(false, "codeSigning"),
                SubjectKeyIdentifier(false),
                AuthorityKeyIdentifier(false)
            ],
            Ui = Ui("CodeSigning", Rfc5280Category)
        };

        private static CertificateProfileKeyOptions DefaultSubscriberKey() => new()
        {
            AllowedKeyTypes = [KeyTypeCodes.RSA, KeyTypeCodes.EC],
            DefaultKeyType = KeyTypeCodes.RSA,
            Rsa = new() { DefaultKeySize = 2048, AllowedKeySizes = [2048, 3072, 4096] },
            Ec = new() { DefaultCurve = EcCurveCodes.Secp256r1, AllowedCurves = [EcCurveCodes.Secp256r1, EcCurveCodes.Secp384r1] }
        };

        private static CertificateProfileKeyOptions DefaultCaKey() => new()
        {
            AllowedKeyTypes = [KeyTypeCodes.RSA, KeyTypeCodes.EC],
            DefaultKeyType = KeyTypeCodes.RSA,
            Rsa = new() { DefaultKeySize = 4096, AllowedKeySizes = [2048, 3072, 4096] },
            Ec = new() { DefaultCurve = EcCurveCodes.Secp384r1, AllowedCurves = [EcCurveCodes.Secp256r1, EcCurveCodes.Secp384r1] }
        };

        private static CertificateProfileSubjectOptions Subject(string commonName) => new()
        {
            Mode = "Normal",
            RequiredFields = ["CN"],
            OptionalFields = ["C", "ST", "L", "O", "OU"],
            Defaults =
            [
                new()
                {
                    Oid = "2.5.4.3",
                    DisplayName = "CN (2.5.4.3)",
                    Values = [commonName],
                    MultipleValueMode = "MultipleFieldInstances",
                    Encoding = "Default"
                }
            ]
        };

        private static CertificateProfileExtensionDefinition BasicConstraints(bool critical, bool isCa, bool includePathLength = false, int pathLength = 0) =>
            Extension(X509ExtensionCatalog.BasicConstraintsCode, critical, new JsonObject
            {
                ["isCertificateAuthority"] = isCa,
                ["includePathLengthConstraint"] = includePathLength,
                ["pathLengthConstraint"] = pathLength
            });

        private static CertificateProfileExtensionDefinition KeyUsage(
            bool critical,
            bool digitalSignature = false,
            bool keyEncipherment = false,
            bool keyCertSign = false,
            bool crlSign = false) =>
            Extension(X509ExtensionCatalog.KeyUsageCode, critical, new JsonObject
            {
                ["digitalSignature"] = digitalSignature,
                ["keyEncipherment"] = keyEncipherment,
                ["keyCertSign"] = keyCertSign,
                ["crlSign"] = crlSign
            });

        private static CertificateProfileExtensionDefinition ExtendedKeyUsage(bool critical, params string[] usages) =>
            Extension(X509ExtensionCatalog.ExtendedKeyUsageCode, critical, new JsonObject
            {
                ["usages"] = new JsonArray(usages.Select(x => JsonValue.Create(x)).ToArray())
            });

        private static CertificateProfileExtensionDefinition SubjectAlternativeName(bool critical, bool required, IReadOnlyList<ProfileGeneralName> names) =>
            Extension(X509ExtensionCatalog.SubjectAlternativeNameCode, critical, new JsonObject
            {
                ["names"] = new JsonArray([.. names.Select(x => new JsonObject
                {
                    ["kind"] = x.Kind,
                    ["value"] = x.Value
                })])
            }, required);

        private static CertificateProfileExtensionDefinition CertificatePolicies(bool critical, string policyOid, string displayName) =>
            Extension(X509ExtensionCatalog.CertificatePoliciesCode, critical, new JsonObject
            {
                ["policies"] = new JsonArray(new JsonObject
                {
                    ["policyOid"] = policyOid,
                    ["displayName"] = displayName
                })
            });

        private static CertificateProfileExtensionDefinition SubjectKeyIdentifier(bool critical) =>
            Extension(X509ExtensionCatalog.SubjectKeyIdentifierCode, critical, new JsonObject
            {
                ["source"] = "DerivedFromSubjectPublicKey"
            });

        private static CertificateProfileExtensionDefinition AuthorityKeyIdentifier(bool critical) =>
            Extension(X509ExtensionCatalog.AuthorityKeyIdentifierCode, critical, new JsonObject
            {
                ["source"] = "DerivedFromIssuerPublicKey"
            });

        private static CertificateProfileExtensionDefinition Extension(string code, bool critical, JsonObject options, bool required = false) => new()
        {
            Code = code,
            Critical = critical,
            Required = required,
            Options = options
        };

        private static CertificateProfileStandardReference Rfc5280(string section) => new()
        {
            Name = "RFC 5280",
            Section = section
        };

        private static CertificateProfileStandardReference CabfTlsBr(string section) => new()
        {
            Name = "CA/B Forum TLS Baseline Requirements",
            Section = section
        };

        private static CertificateProfileUiOptions Ui(params string[] tags) => new()
        {
            AllowUserOverrides = true,
            AllowMalformedOptions = true,
            RecommendedFor = [.. tags]
        };

        private sealed record ProfileGeneralName(string Kind, string Value);
    }
}
