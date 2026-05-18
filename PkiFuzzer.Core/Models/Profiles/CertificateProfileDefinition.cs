using System.Text.Json.Nodes;

namespace PkiFuzzer.Core.Models.Profiles
{
    public sealed class CertificateProfileDefinition
    {
        public int SchemaVersion { get; set; } = 1;
        public string ProfileCode { get; set; } = string.Empty;
        public string ProfileVersion { get; set; } = "1.0.0";
        public string DisplayName { get; set; } = string.Empty;
        public string? Description { get; set; }
        public string Category { get; set; } = string.Empty;

        public ProfileComplianceLevel ComplianceLevel { get; set; } = ProfileComplianceLevel.Draft;

        public List<CertificateProfileStandardReference> Standards { get; set; } = [];
        public CertificateProfileOutputOptions Output { get; set; } = new();
        public CertificateProfileKeyOptions Key { get; set; } = new();
        public CertificateProfileValidityOptions Validity { get; set; } = new();
        public CertificateProfileSubjectOptions Subject { get; set; } = new();
        public List<CertificateProfileExtensionDefinition> Extensions { get; set; } = [];
        public CertificateProfileUiOptions Ui { get; set; } = new();
    }

    public sealed class CertificateProfileStandardReference
    {
        public string Name { get; set; } = string.Empty;
        public string? Version { get; set; }
        public string? Section { get; set; }
        public string? Url { get; set; }
    }

    public sealed class CertificateProfileOutputOptions
    {
        public bool GenerateCsr { get; set; } = true;
        public bool IncludeExtensionsInCsr { get; set; } = true;
        public bool GenerateCertificate { get; set; } = true;
        public string DefaultOutputMode { get; set; } = "SelfSignedCertificate";
    }

    public sealed class CertificateProfileKeyOptions
    {
        public List<string> AllowedKeyTypes { get; set; } = ["RSA", "EC"];
        public string DefaultKeyType { get; set; } = "RSA";
        public CertificateProfileRsaKeyOptions Rsa { get; set; } = new();
        public CertificateProfileEcKeyOptions Ec { get; set; } = new();
        public string? DefaultSignatureAlgorithmCode { get; set; }
    }

    public sealed class CertificateProfileRsaKeyOptions
    {
        public int DefaultKeySize { get; set; } = 2048;
        public List<int> AllowedKeySizes { get; set; } = [2048, 3072, 4096];
    }

    public sealed class CertificateProfileEcKeyOptions
    {
        public string DefaultCurve { get; set; } = "secp256r1";
        public List<string> AllowedCurves { get; set; } = ["secp256r1", "secp384r1"];
    }

    public sealed class CertificateProfileValidityOptions
    {
        public int DefaultDays { get; set; } = 365;
        public int? MaximumDays { get; set; }
    }

    public sealed class CertificateProfileSubjectOptions
    {
        public string Mode { get; set; } = "Normal";
        public List<CertificateProfileSubjectFieldDefinition> Defaults { get; set; } = [];
        public List<string> RequiredFields { get; set; } = [];
        public List<string> OptionalFields { get; set; } = [];
    }

    public sealed class CertificateProfileSubjectFieldDefinition
    {
        public string Oid { get; set; } = string.Empty;
        public string DisplayName { get; set; } = string.Empty;
        public List<string> Values { get; set; } = [];
        public string MultipleValueMode { get; set; } = "MultipleFieldInstances";
        public string Encoding { get; set; } = "Default";
    }

    public sealed class CertificateProfileExtensionDefinition
    {
        public string Code { get; set; } = string.Empty;
        public bool Critical { get; set; }
        public bool Required { get; set; }
        public JsonObject Options { get; set; } = [];
    }

    public sealed class CertificateProfileUiOptions
    {
        public bool AllowUserOverrides { get; set; } = true;
        public bool AllowMalformedOptions { get; set; } = true;
        public List<string> RecommendedFor { get; set; } = [];
    }
}
