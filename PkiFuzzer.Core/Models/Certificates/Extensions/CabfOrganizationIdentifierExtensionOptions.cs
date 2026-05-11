using PkiFuzzer.Core.Constants.Certificates;
using PkiFuzzer.Core.Constants.Oid;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class CabfOrganizationIdentifierExtensionOptions : CertificateExtensionOptionsBase
    {
        public string ExtensionOid { get; } = CabForumObjectIdentifiers.CabFOrganizationIdentifier.Id;

        public override string Oid => ExtensionOid;

        public override string DisplayName => ExtensionsNames.CabfOrganizationIdentifier;

        public string RegistrationSchemeIdentifier { get; set; } = "NTR";

        public string RegistrationCountry { get; set; } = "RO";

        public bool IncludeRegistrationStateOrProvince { get; set; }

        public string? RegistrationStateOrProvince { get; set; }

        public string RegistrationReference { get; set; } = "J40/1234/2024";

        public bool AllowInvalidRegistrationSchemeIdentifierLength { get; set; }

        public bool AllowInvalidRegistrationCountryLength { get; set; }

        public bool AllowEmptyRegistrationReference { get; set; }

        public bool EncodeSchemeIdentifierAsUtf8String { get; set; }

        public bool EncodeCountryAsUtf8String { get; set; }

        public bool EncodeStateOrProvinceAsUtf8String { get; set; }

        public bool EncodeRegistrationReferenceAsPrintableString { get; set; }

        public bool UseExplicitTagForStateOrProvince { get; set; }

        public bool OmitRegistrationReference { get; set; }

        public bool AllowEmptySequence { get; set; }
    }
}