using PkiFuzzer.Core.Constants.Certificates;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Interfaces.KeyGeneration;
using PkiFuzzer.Core.Interfaces.Profiles;
using PkiFuzzer.Core.Models;
using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;
using PkiFuzzer.Core.Models.KeyGeneration;
using PkiFuzzer.Core.Models.KeyTypes;
using PkiFuzzer.Core.Models.KeyTypes.Ec;
using PkiFuzzer.Core.Models.Profiles;
using System.Text.Json.Nodes;

namespace PkiFuzzer.Core.Services.Profiles
{
    public sealed class CertificateProfileMaterializer(ISupportedKeyRegistry keyRegistry,
                                                       IX509SubjectGenerator subjectGenerator,
                                                       ICertificateProfileValidator validator) : ICertificateProfileMaterializer
    {
        public CertificateBuildRequest Materialize(CertificateProfileDefinition profile)
        {
            CertificateBuildRequest request = new();
            ApplyTo(profile, request);
            return request;
        }

        public void ApplyTo(CertificateProfileDefinition profile, CertificateBuildRequest target)
        {
            ArgumentNullException.ThrowIfNull(profile);
            ArgumentNullException.ThrowIfNull(target);

            CertificateProfileValidationResult validationResult = validator.Validate(profile);
            if (!validationResult.IsValid)
            {
                throw new InvalidOperationException("The certificate profile is invalid: " +
                    string.Join(" ", validationResult.Errors));
            }

            KeyTypeBase keyType = ResolveKeyType(profile.Key.DefaultKeyType);
            KeyGenSpecBase keySpec = CreateKeyGenSpec(profile, keyType);
            CertificateSubjectOptions subjectOptions = CreateSubjectOptions(profile.Subject);
            IReadOnlyList<SignatureAlgorithmOption> signatureAlgorithms = keyType.SupportsSigning
                ? keyType.GetSupportedSignatureAlgorithms(keySpec)
                : [];

            target.KeyType = keyType;
            target.KeyGenSpec = keySpec;
            target.GenerateCsr = profile.Output.GenerateCsr && keyType.SupportsSigning;
            target.IncludeExtensionsInCsr = profile.Output.IncludeExtensionsInCsr;
            target.GenerateCertificate = profile.Output.GenerateCertificate;
            target.OutputMode = ResolveOutputMode(profile.Output.DefaultOutputMode, keyType);
            target.Validity = CreateValidity(profile.Validity);
            target.SubjectOptions = subjectOptions;
            target.Subject = subjectGenerator.ConstructSubject(subjectOptions);
            target.Extensions = CreateExtensions(profile.Extensions);
            target.CsrSignatureAlgorithm = signatureAlgorithms.FirstOrDefault(x => x.AllowedForCsr);
            target.CertificateSignatureAlgorithm = signatureAlgorithms.FirstOrDefault(x => x.AllowedForCertificate);
            target.CaSigning = new CaSigningOptions
            {
                IssuerSourceMode = CertificateIssuerSourceMode.DummyIssuer
            };
            target.SerialNumberOptions = new CertificateSerialNumberOptions();
        }

        private KeyTypeBase ResolveKeyType(string keyTypeCode)
        {
            return keyRegistry.GetSupportedKeys().FirstOrDefault(x =>
                       string.Equals(x.Code, keyTypeCode, StringComparison.OrdinalIgnoreCase))
                   ?? throw new ArgumentOutOfRangeException(
                       nameof(keyTypeCode),
                       keyTypeCode,
                       $"Unsupported key type '{keyTypeCode}'.");
        }

        private static KeyGenSpecBase CreateKeyGenSpec(CertificateProfileDefinition profile, KeyTypeBase keyType)
        {
            KeyGenSpecBase keySpec = keyType.CreateDefaultKeyGenSpec();

            switch (keySpec)
            {
                case RsaKeyGenSpec rsa:
                    rsa.KeySize = profile.Key.Rsa.DefaultKeySize;
                    break;

                case EcKeyGenSpec ec:
                    ec.NamedCurve = profile.Key.Ec.DefaultCurve;
                    ec.ParameterEncoding = EcParameterEncoding.NamedCurve;
                    break;
            }

            return keySpec;
        }

        private static CertificateOutputMode ResolveOutputMode(string outputMode, KeyTypeBase keyType)
        {
            if (!Enum.TryParse(outputMode, ignoreCase: true, out CertificateOutputMode parsed))
            {
                parsed = CertificateOutputMode.SelfSignedCertificate;
            }

            if (!keyType.SupportsSigning && parsed is CertificateOutputMode.CsrOnly or CertificateOutputMode.SelfSignedCertificate)
            {
                return CertificateOutputMode.CaSignedCertificate;
            }

            return parsed;
        }

        private static CertificateValidityOptions CreateValidity(CertificateProfileValidityOptions validity)
        {
            DateTime startDate = DateTime.UtcNow;

            return new CertificateValidityOptions
            {
                StartDate = startDate,
                EndDate = startDate.AddDays(validity.DefaultDays)
            };
        }

        private static CertificateSubjectOptions CreateSubjectOptions(CertificateProfileSubjectOptions subject)
        {
            SubjectMode mode = Enum.Parse<SubjectMode>(subject.Mode, ignoreCase: true);

            return new CertificateSubjectOptions
            {
                Mode = mode,
                Fields = [.. subject.Defaults.Select(CreateSubjectField)]
            };
        }

        private static SubjectFieldEntry CreateSubjectField(CertificateProfileSubjectFieldDefinition field)
        {
            return new SubjectFieldEntry
            {
                Oid = field.Oid,
                DisplayName = field.DisplayName,
                Values = [.. field.Values],
                Encoding = Enum.Parse<SubjectFieldEncoding>(field.Encoding, ignoreCase: true),
                MultipleValueMode = Enum.Parse<SubjectMultipleValueMode>(field.MultipleValueMode, ignoreCase: true)
            };
        }

        private static CertificateExtensionsOptions CreateExtensions(IReadOnlyList<CertificateProfileExtensionDefinition> definitions)
        {
            return new CertificateExtensionsOptions
            {
                Extensions = [.. definitions.Select(CreateExtension)]
            };
        }

        private static CertificateExtensionOptionsBase CreateExtension(CertificateProfileExtensionDefinition definition)
        {
            return definition.Code switch
            {
                X509ExtensionCatalog.BasicConstraintsCode => CreateBasicConstraints(definition),
                X509ExtensionCatalog.KeyUsageCode => CreateKeyUsage(definition),
                X509ExtensionCatalog.ExtendedKeyUsageCode => CreateExtendedKeyUsage(definition),
                X509ExtensionCatalog.SubjectAlternativeNameCode => CreateSubjectAlternativeName(definition),
                X509ExtensionCatalog.SubjectKeyIdentifierCode => CreateSubjectKeyIdentifier(definition),
                X509ExtensionCatalog.AuthorityKeyIdentifierCode => CreateAuthorityKeyIdentifier(definition),
                X509ExtensionCatalog.CertificatePoliciesCode => CreateCertificatePolicies(definition),
                X509ExtensionCatalog.NameConstraintsCode => CreateNameConstraints(definition),
                _ => throw new NotSupportedException($"Profile materialization for extension '{definition.Code}' is not implemented yet.")
            };
        }

        private static BasicConstraintsExtensionOptions CreateBasicConstraints(CertificateProfileExtensionDefinition definition)
        {
            JsonObject options = definition.Options;

            return new BasicConstraintsExtensionOptions
            {
                Critical = definition.Critical,
                IsCertificateAuthority = GetBool(options, "isCertificateAuthority"),
                IncludePathLengthConstraint = GetBool(options, "includePathLengthConstraint"),
                PathLengthConstraint = GetInt(options, "pathLengthConstraint")
            };
        }

        private static KeyUsageExtensionOptions CreateKeyUsage(CertificateProfileExtensionDefinition definition)
        {
            JsonObject options = definition.Options;

            return new KeyUsageExtensionOptions
            {
                Critical = definition.Critical,
                DigitalSignature = GetBool(options, "digitalSignature"),
                NonRepudiation = GetBool(options, "nonRepudiation"),
                KeyEncipherment = GetBool(options, "keyEncipherment"),
                DataEncipherment = GetBool(options, "dataEncipherment"),
                KeyAgreement = GetBool(options, "keyAgreement"),
                KeyCertSign = GetBool(options, "keyCertSign"),
                CrlSign = GetBool(options, "crlSign"),
                EncipherOnly = GetBool(options, "encipherOnly"),
                DecipherOnly = GetBool(options, "decipherOnly")
            };
        }

        private static ExtendedKeyUsageExtensionOptions CreateExtendedKeyUsage(CertificateProfileExtensionDefinition definition)
        {
            List<ExtendedKeyUsageEntry> usages = [];

            foreach (string usageCodeOrOid in GetStringArray(definition.Options, "usages"))
            {
                usages.Add(CreateExtendedKeyUsageEntry(usageCodeOrOid));
            }

            return new ExtendedKeyUsageExtensionOptions
            {
                Critical = definition.Critical,
                Usages = usages,
                IncludeExtendedUsages = true,
                IncludeDeprecatedUsages = true,
                IncludeVendorSpecificUsages = true
            };
        }

        private static SubjectAlternativeNameExtensionOptions CreateSubjectAlternativeName(CertificateProfileExtensionDefinition definition)
        {
            return new SubjectAlternativeNameExtensionOptions
            {
                Critical = definition.Critical,
                Names = [.. GetObjectArray(definition.Options, "names").Select(CreateGeneralNameEntry)],
                AllowEmptyGeneralNameValues = GetBool(definition.Options, "allowEmptyGeneralNameValues")
            };
        }

        private static SubjectKeyIdentifierExtensionOptions CreateSubjectKeyIdentifier(CertificateProfileExtensionDefinition definition)
        {
            return new SubjectKeyIdentifierExtensionOptions
            {
                Critical = definition.Critical,
                Source = GetEnum(definition.Options, "source", SubjectKeyIdentifierSource.DerivedFromSubjectPublicKey),
                CustomKeyIdentifierHex = GetString(definition.Options, "customKeyIdentifierHex"),
                AllowEmptyKeyIdentifier = GetBool(definition.Options, "allowEmptyKeyIdentifier")
            };
        }

        private static AuthorityKeyIdentifierExtensionOptions CreateAuthorityKeyIdentifier(CertificateProfileExtensionDefinition definition)
        {
            return new AuthorityKeyIdentifierExtensionOptions
            {
                Critical = definition.Critical,
                Source = GetEnum(definition.Options, "source", AuthorityKeyIdentifierSource.DerivedFromIssuerPublicKey),
                CustomKeyIdentifierHex = GetString(definition.Options, "customKeyIdentifierHex"),
                AllowEmptyKeyIdentifier = GetBool(definition.Options, "allowEmptyKeyIdentifier")
            };
        }

        private static CertificatePoliciesExtensionOptions CreateCertificatePolicies(CertificateProfileExtensionDefinition definition)
        {
            return new CertificatePoliciesExtensionOptions
            {
                Critical = definition.Critical,
                Policies = [.. GetObjectArray(definition.Options, "policies").Select(CreateCertificatePolicyEntry)],
                AllowEmptyPoliciesSequence = GetBool(definition.Options, "allowEmptyPoliciesSequence"),
                AllowDuplicatePolicyOids = GetBool(definition.Options, "allowDuplicatePolicyOids"),
                AllowEmptyCpsUri = GetBool(definition.Options, "allowEmptyCpsUri"),
                AllowEmptyUserNotice = GetBool(definition.Options, "allowEmptyUserNotice")
            };
        }

        private static NameConstraintsExtensionOptions CreateNameConstraints(CertificateProfileExtensionDefinition definition)
        {
            return new NameConstraintsExtensionOptions
            {
                Critical = definition.Critical,
                PermittedSubtrees = [.. GetObjectArray(definition.Options, "permittedSubtrees").Select(CreateNameConstraintSubtreeEntry)],
                ExcludedSubtrees = [.. GetObjectArray(definition.Options, "excludedSubtrees").Select(CreateNameConstraintSubtreeEntry)],
                AllowEmptyExtension = GetBool(definition.Options, "allowEmptyExtension"),
                AllowEmptySubtreeValue = GetBool(definition.Options, "allowEmptySubtreeValue"),
                AllowIpWithoutNetmask = GetBool(definition.Options, "allowIpWithoutNetmask")
            };
        }

        private static GeneralNameEntry CreateGeneralNameEntry(JsonObject item)
        {
            return new GeneralNameEntry
            {
                Kind = GetEnum(item, "kind", GeneralNameKind.DnsName),
                Value = GetString(item, "value") ?? string.Empty,
                OtherNameTypeOid = GetString(item, "otherNameTypeOid"),
                OtherNameEncoding = GetEnum(item, "otherNameEncoding", SubjectFieldEncoding.Utf8String)
            };
        }

        private static NameConstraintSubtreeEntry CreateNameConstraintSubtreeEntry(JsonObject item)
        {
            return new NameConstraintSubtreeEntry
            {
                Kind = GetEnum(item, "kind", GeneralNameKind.DnsName),
                Value = GetString(item, "value") ?? string.Empty,
                IncludeMinimum = GetBool(item, "includeMinimum"),
                Minimum = GetInt(item, "minimum"),
                IncludeMaximum = GetBool(item, "includeMaximum"),
                Maximum = GetInt(item, "maximum")
            };
        }

        private static CertificatePolicyEntry CreateCertificatePolicyEntry(JsonObject item)
        {
            return new CertificatePolicyEntry
            {
                PolicyOid = GetString(item, "policyOid") ?? string.Empty,
                DisplayName = GetString(item, "displayName") ?? string.Empty,
                IncludeCpsUri = GetBool(item, "includeCpsUri"),
                CpsUri = GetString(item, "cpsUri"),
                IncludeUserNotice = GetBool(item, "includeUserNotice"),
                UserNoticeOrganization = GetString(item, "userNoticeOrganization"),
                UserNoticeNumbers = GetString(item, "userNoticeNumbers"),
                UserNoticeExplicitText = GetString(item, "userNoticeExplicitText"),
                UserNoticeTextEncoding = GetEnum(item, "userNoticeTextEncoding", CertificatePolicyDisplayTextEncoding.Utf8String)
            };
        }

        private static ExtendedKeyUsageEntry CreateExtendedKeyUsageEntry(string codeOrOid)
        {
            return codeOrOid.Trim() switch
            {
                "serverAuth" => ExtendedKeyUsageEntry.FromCatalogItem(ExtendedKeyUsageCatalog.ServerAuth),
                "clientAuth" => ExtendedKeyUsageEntry.FromCatalogItem(ExtendedKeyUsageCatalog.ClientAuth),
                "codeSigning" => ExtendedKeyUsageEntry.FromCatalogItem(ExtendedKeyUsageCatalog.CodeSigning),
                "emailProtection" => ExtendedKeyUsageEntry.FromCatalogItem(ExtendedKeyUsageCatalog.EmailProtection),
                "timeStamping" => ExtendedKeyUsageEntry.FromCatalogItem(ExtendedKeyUsageCatalog.TimeStamping),
                "ocspSigning" => ExtendedKeyUsageEntry.FromCatalogItem(ExtendedKeyUsageCatalog.OcspSigning),
                _ => ExtendedKeyUsageEntry.FromCustomOid(codeOrOid)
            };
        }

        private static bool GetBool(JsonObject options, string propertyName, bool defaultValue = false)
        {
            JsonNode? node = GetNode(options, propertyName);
            return node?.GetValue<bool>() ?? defaultValue;
        }

        private static int GetInt(JsonObject options, string propertyName, int defaultValue = 0)
        {
            JsonNode? node = GetNode(options, propertyName);
            return node?.GetValue<int>() ?? defaultValue;
        }

        private static string? GetString(JsonObject options, string propertyName)
        {
            JsonNode? node = GetNode(options, propertyName);
            return node?.GetValue<string>();
        }

        private static TEnum GetEnum<TEnum>(JsonObject options, string propertyName, TEnum defaultValue)
            where TEnum : struct
        {
            string? value = GetString(options, propertyName);
            return string.IsNullOrWhiteSpace(value)
                ? defaultValue
                : Enum.Parse<TEnum>(value, ignoreCase: true);
        }

        private static IEnumerable<string> GetStringArray(JsonObject options, string propertyName)
        {
            if (GetNode(options, propertyName) is not JsonArray array)
            {
                yield break;
            }

            foreach (JsonNode? node in array)
            {
                string? value = node?.GetValue<string>();
                if (!string.IsNullOrWhiteSpace(value))
                {
                    yield return value;
                }
            }
        }

        private static IEnumerable<JsonObject> GetObjectArray(JsonObject options, string propertyName)
        {
            if (GetNode(options, propertyName) is not JsonArray array)
            {
                yield break;
            }

            foreach (JsonNode? node in array)
            {
                if (node is JsonObject obj)
                {
                    yield return obj;
                }
            }
        }

        private static JsonNode? GetNode(JsonObject options, string propertyName)
        {
            KeyValuePair<string, JsonNode?> match = options.FirstOrDefault(x =>
                string.Equals(x.Key, propertyName, StringComparison.OrdinalIgnoreCase));

            return string.IsNullOrEmpty(match.Key) ? null : match.Value;
        }
    }
}
