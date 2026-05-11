using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Constants.Certificates
{
    public static class Oug140SubjectDirectoryAttributeFactory
    {
        public const string ProfessionalCapacitySuffix = "1";
        public const string QualificationTitleSuffix = "2";
        public const string AuthorizationIdentifierSuffix = "3";
        public const string DomainSpecialtySuffix = "4";
        public const string CoordinatorOrDesignerSuffix = "5";
        public const string CompetentAuthoritySuffix = "6";
        public const string AuthorizationIssuedAtSuffix = "7";
        public const string AuthorizationExpiresAtSuffix = "8";
        public const string SubjectReservedSuffix = "10";
        public const string ProviderReservedSuffix = "11";

        public static List<SubjectDirectoryAttributeEntry> CreateArchitectWithSigningRightSample(string oidBase)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(oidBase);

            string normalizedOidBase = NormalizeOidBase(oidBase);

            return
            [
                new SubjectDirectoryAttributeEntry
                {
                    AttributeOid = BuildOid(normalizedOidBase, ProfessionalCapacitySuffix),
                    DisplayName = "Professional capacity",
                    Prefix = "CP",
                    Content = "architect",
                    Encoding = SubjectDirectoryAttributeValueEncoding.Utf8String,
                    UsePrefixAndContentFormat = true
                },
                new SubjectDirectoryAttributeEntry
                {
                    AttributeOid = BuildOid(normalizedOidBase, QualificationTitleSuffix),
                    DisplayName = "Qualification title",
                    Prefix = "TL",
                    Content = "architect with signing right",
                    Encoding = SubjectDirectoryAttributeValueEncoding.Utf8String,
                    UsePrefixAndContentFormat = true
                },
                new SubjectDirectoryAttributeEntry
                {
                    AttributeOid = BuildOid(normalizedOidBase, AuthorizationIdentifierSuffix),
                    DisplayName = "Authorization identifier",
                    Prefix = "ID",
                    Content = "TNA-12345",
                    Encoding = SubjectDirectoryAttributeValueEncoding.Utf8String,
                    UsePrefixAndContentFormat = true
                },
                new SubjectDirectoryAttributeEntry
                {
                    AttributeOid = BuildOid(normalizedOidBase, DomainSpecialtySuffix),
                    DisplayName = "Domain or specialty",
                    Prefix = "DM",
                    Content = "architecture",
                    Encoding = SubjectDirectoryAttributeValueEncoding.Utf8String,
                    UsePrefixAndContentFormat = true
                },
                new SubjectDirectoryAttributeEntry
                {
                    AttributeOid = BuildOid(normalizedOidBase, CoordinatorOrDesignerSuffix),
                    DisplayName = "Coordinator or designer role",
                    Prefix = "CE",
                    Content = "designer",
                    Encoding = SubjectDirectoryAttributeValueEncoding.Utf8String,
                    UsePrefixAndContentFormat = true
                },
                new SubjectDirectoryAttributeEntry
                {
                    AttributeOid = BuildOid(normalizedOidBase, CompetentAuthoritySuffix),
                    DisplayName = "Competent authority",
                    Prefix = "AC",
                    Content = "Romanian Order of Architects",
                    Encoding = SubjectDirectoryAttributeValueEncoding.Utf8String,
                    UsePrefixAndContentFormat = true
                },
                new SubjectDirectoryAttributeEntry
                {
                    AttributeOid = BuildOid(normalizedOidBase, AuthorizationIssuedAtSuffix),
                    DisplayName = "Authorization issued at",
                    Prefix = "IN",
                    Content = "2024-01-01",
                    Encoding = SubjectDirectoryAttributeValueEncoding.Utf8String,
                    UsePrefixAndContentFormat = true
                },
                new SubjectDirectoryAttributeEntry
                {
                    AttributeOid = BuildOid(normalizedOidBase, AuthorizationExpiresAtSuffix),
                    DisplayName = "Authorization expires at",
                    Prefix = "EX",
                    Content = "2029-01-01",
                    Encoding = SubjectDirectoryAttributeValueEncoding.Utf8String,
                    UsePrefixAndContentFormat = true
                }
            ];
        }

        public static List<SubjectDirectoryAttributeEntry> CreateMultipleArchitectRightsSample(string oidBase)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(oidBase);

            string normalizedOidBase = NormalizeOidBase(oidBase);

            return
            [
                new SubjectDirectoryAttributeEntry
                {
                    AttributeOid = BuildOid(normalizedOidBase, ProfessionalCapacitySuffix),
                    DisplayName = "Professional capacity #1",
                    Prefix = "CP1",
                    Content = "architect",
                    Encoding = SubjectDirectoryAttributeValueEncoding.Utf8String,
                    UsePrefixAndContentFormat = true
                },
                new SubjectDirectoryAttributeEntry
                {
                    AttributeOid = BuildOid(normalizedOidBase, ProfessionalCapacitySuffix),
                    DisplayName = "Professional capacity #2",
                    Prefix = "CP2",
                    Content = "urban planner",
                    Encoding = SubjectDirectoryAttributeValueEncoding.Utf8String,
                    UsePrefixAndContentFormat = true
                },
                new SubjectDirectoryAttributeEntry
                {
                    AttributeOid = BuildOid(normalizedOidBase, QualificationTitleSuffix),
                    DisplayName = "Qualification title #1",
                    Prefix = "TL1",
                    Content = "architect with signing right",
                    Encoding = SubjectDirectoryAttributeValueEncoding.Utf8String,
                    UsePrefixAndContentFormat = true
                },
                new SubjectDirectoryAttributeEntry
                {
                    AttributeOid = BuildOid(normalizedOidBase, QualificationTitleSuffix),
                    DisplayName = "Qualification title #2",
                    Prefix = "TL2",
                    Content = "specialist with signing right",
                    Encoding = SubjectDirectoryAttributeValueEncoding.Utf8String,
                    UsePrefixAndContentFormat = true
                }
            ];
        }

        private static string NormalizeOidBase(string oidBase)
        {
            return oidBase.Trim().TrimEnd('.');
        }

        private static string BuildOid(string normalizedOidBase, string suffix)
        {
            return $"{normalizedOidBase}.{suffix}";
        }
    }
}