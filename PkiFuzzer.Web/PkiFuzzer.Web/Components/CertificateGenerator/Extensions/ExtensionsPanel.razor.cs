using Microsoft.AspNetCore.Components;
using PkiFuzzer.Core.Constants.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;
using PkiFuzzer.Web.Config;

namespace PkiFuzzer.Web.Components.CertificateGenerator.Extensions
{
    public partial class ExtensionsPanel
    {
        [Parameter]
        public CertificateExtensionsOptions Model { get; set; } = default!;

        [Inject]
        private IConfiguration Configuration { get; set; } = default!;

        private X509ExtensionCatalogItem? _selectedExtension;
        private string? _error;

        private bool AddExtensionDisabled =>
            _selectedExtension is null;

        private string ExtensionsSummary
        {
            get
            {
                int count = Model.Extensions.Count;
                if (count == 0)
                {
                    return "No extensions added";
                }

                string pluralSuffix = count == 1 ? string.Empty : "s";
                return $"{count} extension{pluralSuffix} added";
            }
        }

        private static Task<IEnumerable<X509ExtensionCatalogItem>> SearchExtensionsAsync(string value,
                                                                                         CancellationToken cancellationToken)
        {
            IEnumerable<X509ExtensionCatalogItem> result = X509ExtensionCatalog.All;

            if (!string.IsNullOrWhiteSpace(value))
            {
                string searchValue = value.Trim();

                result = result.Where(item =>
                    item.DisplayName.Contains(searchValue, StringComparison.OrdinalIgnoreCase) ||
                    item.Oid.Contains(searchValue, StringComparison.OrdinalIgnoreCase) ||
                    item.Code.Contains(searchValue, StringComparison.OrdinalIgnoreCase) ||
                    item.Group.Contains(searchValue, StringComparison.OrdinalIgnoreCase));
            }

            return Task.FromResult(result);
        }

        private static string FormatExtension(X509ExtensionCatalogItem? item)
        {
            return item is null
                ? string.Empty
                : $"{item.Group} / {item.DisplayName} ({item.Oid})";
        }

        private void OnSelectedExtensionChanged(X509ExtensionCatalogItem? item)
        {
            _selectedExtension = item;
            _error = null;
        }

        private void AddSelectedExtension()
        {
            _error = null;

            if (_selectedExtension is null)
            {
                return;
            }

            if (_selectedExtension.Code != X509ExtensionCatalog.CustomExtensionCode &&
                    Model.Extensions.Any(extension => string.Equals(extension.Oid, _selectedExtension.Oid, StringComparison.Ordinal)))
            {
                _error = $"{_selectedExtension.DisplayName} is already added.";

                return;
            }

            CertificateExtensionOptionsBase extension = CreateExtension(_selectedExtension);

            Model.Extensions.Add(extension);
            _selectedExtension = null;
        }

        private string GetDefaultUri(string configKey, string fallbackRelativePath)
        {
            string? configuredValue = Configuration[configKey];

            return string.IsNullOrWhiteSpace(configuredValue)
                ? fallbackRelativePath
                : configuredValue;
        }

        private CertificateExtensionOptionsBase CreateExtension(X509ExtensionCatalogItem item)
        {
            return item.Code switch
            {
                X509ExtensionCatalog.BasicConstraintsCode => new BasicConstraintsExtensionOptions
                {
                    Critical = true,
                    IsCertificateAuthority = false,
                    IncludePathLengthConstraint = false,
                    PathLengthConstraint = 0
                },

                X509ExtensionCatalog.KeyUsageCode => new KeyUsageExtensionOptions
                {
                    Critical = true,
                    DigitalSignature = true,
                    KeyEncipherment = true
                },

                X509ExtensionCatalog.ExtendedKeyUsageCode => new ExtendedKeyUsageExtensionOptions
                {
                    Critical = false,
                    Usages =
                    [
                        ExtendedKeyUsageEntry.FromCatalogItem(ExtendedKeyUsageCatalog.ServerAuth)
                    ],
                    IncludeExtendedUsages = false,
                    IncludeDeprecatedUsages = false,
                    IncludeVendorSpecificUsages = false
                },

                X509ExtensionCatalog.SubjectAlternativeNameCode => new SubjectAlternativeNameExtensionOptions
                {
                    Critical = false
                },

                X509ExtensionCatalog.SubjectKeyIdentifierCode => new SubjectKeyIdentifierExtensionOptions
                {
                    Critical = false,
                    Source = SubjectKeyIdentifierSource.DerivedFromSubjectPublicKey,
                    AllowEmptyKeyIdentifier = false
                },

                X509ExtensionCatalog.AuthorityKeyIdentifierCode => new AuthorityKeyIdentifierExtensionOptions
                {
                    Critical = false,
                    Source = AuthorityKeyIdentifierSource.DerivedFromIssuerPublicKey,
                    AllowEmptyKeyIdentifier = false
                },

                X509ExtensionCatalog.CrlDistributionPointsCode => new CrlDistributionPointsExtensionOptions
                {
                    Critical = false,
                    DistributionPoints =
                    [
                        new CrlDistributionPointEntry
                        {
                            NameMode = CrlDistributionPointNameMode.FullName,
                            FullNameNames =
                            [
                                new GeneralNameEntry
                                {
                                    Kind = GeneralNameKind.UniformResourceIdentifier,
                                    Value = GetDefaultUri(CertificateDefaultConfigurationKeys.CrlUri, "/example.crl")
                                }
                            ]
                        }
                    ],
                    AllowEmptyFullName = false,
                    AllowEmptyRelativeNameValue = false,
                    AllowDistributionPointWithoutName = false
                },

                X509ExtensionCatalog.FreshestCrlCode => new FreshestCrlExtensionOptions
                {
                    Critical = false,
                    DistributionPoints =
                    [
                        new CrlDistributionPointEntry
                        {
                            NameMode = CrlDistributionPointNameMode.FullName,
                            FullNameNames =
                            [
                                new GeneralNameEntry
                                {
                                    Kind = GeneralNameKind.UniformResourceIdentifier,
                                    Value = GetDefaultUri(CertificateDefaultConfigurationKeys.CrlUri, "/example-delta.crl")
                                }
                            ]
                        }
                    ],
                    AllowEmptyFullName = false,
                    AllowEmptyRelativeNameValue = false,
                    AllowDistributionPointWithoutName = false
                },

                X509ExtensionCatalog.AuthorityInformationAccessCode => new AuthorityInformationAccessExtensionOptions
                {
                    Critical = false,
                    AllowCustomAccessMethodOid = true,
                    AllowEmptyAccessLocationValue = false,
                    AccessDescriptions =
                    [
                        new AuthorityInformationAccessEntry
                        {
                            AccessMethodCode = AuthorityInformationAccessMethodCatalog.Ocsp.Code,
                            AccessMethodDisplayName = AuthorityInformationAccessMethodCatalog.Ocsp.DisplayName,
                            AccessMethodOid = AuthorityInformationAccessMethodCatalog.Ocsp.Oid,
                            AccessLocationKind = GeneralNameKind.UniformResourceIdentifier,
                            AccessLocationValue = GetDefaultUri(CertificateDefaultConfigurationKeys.OcspUri, "/ocsp")
                        },
                        new AuthorityInformationAccessEntry
                        {
                            AccessMethodCode = AuthorityInformationAccessMethodCatalog.CaIssuers.Code,
                            AccessMethodDisplayName = AuthorityInformationAccessMethodCatalog.CaIssuers.DisplayName,
                            AccessMethodOid = AuthorityInformationAccessMethodCatalog.CaIssuers.Oid,
                            AccessLocationKind = GeneralNameKind.UniformResourceIdentifier,
                            AccessLocationValue = GetDefaultUri(CertificateDefaultConfigurationKeys.CaIssuerUri, "/ca/ca.cer")
                        }
                    ]
                },

                X509ExtensionCatalog.CertificatePoliciesCode => new CertificatePoliciesExtensionOptions
                {
                    Critical = false,
                    AllowEmptyPoliciesSequence = false,
                    AllowDuplicatePolicyOids = false,
                    AllowEmptyCpsUri = false,
                    AllowEmptyUserNotice = false,
                    Policies =
                    [
                        new CertificatePolicyEntry
                        {
                            PolicyOid = CertificatePolicyCatalog.CabForumDomainValidated.Oid,
                            DisplayName = CertificatePolicyCatalog.CabForumDomainValidated.DisplayName,
                            IncludeCpsUri = true,
                            CpsUri = GetDefaultUri(CertificateDefaultConfigurationKeys.CpsUri, "/cps"),
                            IncludeUserNotice = false,
                            UserNoticeTextEncoding = CertificatePolicyDisplayTextEncoding.Utf8String
                        }
                    ]
                },

                X509ExtensionCatalog.NameConstraintsCode => new NameConstraintsExtensionOptions
                {
                    Critical = true,
                    AllowEmptyExtension = false,
                    AllowEmptySubtreeValue = false,
                    AllowIpWithoutNetmask = false,
                    PermittedSubtrees =
                    [
                        new NameConstraintSubtreeEntry
                        {
                            Kind = GeneralNameKind.DnsName,
                            Value = ".example.test"
                        }
                    ],
                    ExcludedSubtrees = []
                },

                X509ExtensionCatalog.PolicyMappingsCode => new PolicyMappingsExtensionOptions
                {
                    Critical = true,
                    AllowEmptyExtension = false,
                    AllowAnyPolicy = false,
                    AllowEmptyPolicyOid = false,
                    EncodeInvalidOidAsUtf8String = false,
                    Mappings =
                    [
                        new PolicyMappingEntry
                        {
                            IssuerDomainPolicyOid = "1.2.3.4.1",
                            SubjectDomainPolicyOid = "1.2.3.4.2"
                        }
                    ]
                },

                X509ExtensionCatalog.PolicyConstraintsCode => new PolicyConstraintsExtensionOptions
                {
                    Critical = true,
                    IncludeRequireExplicitPolicy = true,
                    RequireExplicitPolicy = 0,
                    IncludeInhibitPolicyMapping = false,
                    InhibitPolicyMapping = 0,
                    AllowEmptyExtension = false,
                    GenerateNegativeRequireExplicitPolicy = false,
                    GenerateNegativeInhibitPolicyMapping = false,
                    UseInvalidRequireExplicitPolicyTag = false,
                    UseInvalidInhibitPolicyMappingTag = false,
                    UseExplicitTaggingForRequireExplicitPolicy = false,
                    UseExplicitTaggingForInhibitPolicyMapping = false,
                    EncodeExtensionAsUtf8String = false
                },

                X509ExtensionCatalog.InhibitAnyPolicyCode => new InhibitAnyPolicyExtensionOptions
                {
                    Critical = true,
                    SkipCerts = 0,
                    AllowNegativeSkipCerts = false,
                    EncodeSkipCertsAsUtf8String = false
                },

                X509ExtensionCatalog.SubjectDirectoryAttributesCode => new SubjectDirectoryAttributesExtensionOptions
                {
                    Critical = false,
                    AllowEmptyExtension = false,
                    AllowDuplicateAttributeOids = true,
                    AllowEmptyAttributeOid = false,
                    AllowEmptyAttributeValue = false,
                    UseMalformedAttributeTypeEncoding = false,
                    EnforceOug140Max64Characters = true
                },

                X509ExtensionCatalog.PrivateKeyUsagePeriodCode => new PrivateKeyUsagePeriodExtensionOptions
                {
                    Critical = false,
                    IncludeNotBefore = true,
                    NotBefore = DateTime.UtcNow,
                    IncludeNotAfter = true,
                    NotAfter = DateTime.UtcNow.AddYears(1),
                    AllowEmptyExtension = false,
                    AllowNotAfterBeforeNotBefore = false,
                    EncodeDatesAsUtcTimeForMalformedTesting = false,
                    UseExplicitTaggingForMalformedTesting = false,
                    SwapTagNumbersForMalformedTesting = false
                },

                X509ExtensionCatalog.IssuerAlternativeNameCode => new IssuerAlternativeNameExtensionOptions
                {
                    Critical = false,
                    Names =
                    [
                        new GeneralNameEntry
                        {
                            Kind = GeneralNameKind.DirectoryName,
                            Value = "CN=Example Issuer,O=Example,C=RO"
                        }
                    ],
                    AllowEmptyGeneralNameValues = false
                },

                X509ExtensionCatalog.CtPrecertificatePoisonCode => new CtPrecertificatePoisonExtensionOptions
                {
                    Critical = true,
                    UseMalformedEmptySequenceValue = false,
                    UseMalformedUtf8StringValue = false,
                    MalformedUtf8StringValue = "not-null"
                },

                X509ExtensionCatalog.SignedCertificateTimestampListCode => new SignedCertificateTimestampListExtensionOptions
                {
                    Critical = false,
                    SignedCertificateTimestamps =
                    [
                        new SignedCertificateTimestampOptions
                        {
                            DisplayName = "ECDSA fake CT log",
                            LogKeyType = SctLogKeyType.EcdsaP256,
                            TimestampMode = SctTimestampMode.CurrentTime,
                            HashAlgorithmMode = SctHashAlgorithmMode.Sha256,
                            SignatureAlgorithmMode = SctSignatureAlgorithmMode.MatchLogKey,
                            SignatureMode = SctSignatureMode.Valid
                        },
                        new SignedCertificateTimestampOptions
                        {
                            DisplayName = "RSA fake CT log",
                            LogKeyType = SctLogKeyType.Rsa2048,
                            TimestampMode = SctTimestampMode.CertificateNotBefore,
                            HashAlgorithmMode = SctHashAlgorithmMode.Sha256,
                            SignatureAlgorithmMode = SctSignatureAlgorithmMode.MatchLogKey,
                            SignatureMode = SctSignatureMode.Valid
                        }
                    ]
                },

                X509ExtensionCatalog.CabfOrganizationIdentifierCode => new CabfOrganizationIdentifierExtensionOptions
                {
                    Critical = false,
                    RegistrationSchemeIdentifier = "NTR",
                    RegistrationCountry = "RO",
                    IncludeRegistrationStateOrProvince = false,
                    RegistrationStateOrProvince = null,
                    RegistrationReference = "J40/1234/2024",
                    AllowInvalidRegistrationSchemeIdentifierLength = false,
                    AllowInvalidRegistrationCountryLength = false,
                    AllowEmptyRegistrationReference = false,
                    EncodeSchemeIdentifierAsUtf8String = false,
                    EncodeCountryAsUtf8String = false,
                    EncodeStateOrProvinceAsUtf8String = false,
                    EncodeRegistrationReferenceAsPrintableString = false,
                    UseExplicitTagForStateOrProvince = false,
                    OmitRegistrationReference = false,
                    AllowEmptySequence = false
                },

                X509ExtensionCatalog.CustomExtensionCode => new CustomExtensionOptions
                {
                    Critical = false,
                    CustomOid = "1.2.3.4.5",
                    ValueMode = CustomExtensionValueMode.Asn1Definition,
                    RawEncoding = CustomExtensionRawEncoding.Hex,
                    RawEncodedValue = "0500",
                    Asn1DefinitionJson =
                        """
                        {
                          "type": "Sequence",
                          "children": [
                            {
                              "type": "ObjectIdentifier",
                              "value": "1.2.3.4"
                            },
                            {
                              "type": "Utf8String",
                              "value": "example"
                            }
                          ]
                        }
                        """
                },

                _ => throw new NotSupportedException(
                    $"No UI model is available for extension '{item.Code}'.")
            };
        }

        private void RemoveExtension(CertificateExtensionOptionsBase extension)
        {
            Model.Extensions.Remove(extension);
        }
    }
}
