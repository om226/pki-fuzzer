using Org.BouncyCastle.Asn1;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    public sealed class CabfOrganizationIdentifierExtensionValueBuilder : IX509ExtensionValueBuilder
    {
        public bool CanHandle(CertificateExtensionOptionsBase extension)
        {
            return extension is CabfOrganizationIdentifierExtensionOptions;
        }

        public Asn1Encodable Build(CertificateExtensionOptionsBase extension,
                                   X509ExtensionBuildContext context)
        {
            if (extension is not CabfOrganizationIdentifierExtensionOptions organizationIdentifier)
            {
                throw new ArgumentException(
                    $"Expected {nameof(CabfOrganizationIdentifierExtensionOptions)}.",
                    nameof(extension));
            }

            return CreateCabfOrganizationIdentifierValue(organizationIdentifier);
        }

        private static DerSequence CreateCabfOrganizationIdentifierValue(CabfOrganizationIdentifierExtensionOptions options)
        {
            ArgumentNullException.ThrowIfNull(options);

            if (options.AllowEmptySequence)
            {
                return new DerSequence();
            }

            ValidateOptions(options);

            Asn1EncodableVector vector = [];

            vector.Add(CreatePrintableOrUtf8String(
                options.RegistrationSchemeIdentifier,
                options.EncodeSchemeIdentifierAsUtf8String));

            vector.Add(CreatePrintableOrUtf8String(
                options.RegistrationCountry,
                options.EncodeCountryAsUtf8String));

            if (options.IncludeRegistrationStateOrProvince)
            {
                Asn1Encodable stateOrProvince = CreatePrintableOrUtf8String(
                    options.RegistrationStateOrProvince ?? string.Empty,
                    options.EncodeStateOrProvinceAsUtf8String);

                vector.Add(new DerTaggedObject(
                    options.UseExplicitTagForStateOrProvince,
                    0,
                    stateOrProvince));
            }

            if (!options.OmitRegistrationReference)
            {
                vector.Add(CreateRegistrationReference(options));
            }

            return new DerSequence(vector);
        }

        private static void ValidateOptions(CabfOrganizationIdentifierExtensionOptions options)
        {
            string registrationSchemeIdentifier =
                options.RegistrationSchemeIdentifier?.Trim() ?? string.Empty;

            string registrationCountry =
                options.RegistrationCountry?.Trim() ?? string.Empty;

            string registrationReference =
                options.RegistrationReference?.Trim() ?? string.Empty;

            if (!options.AllowInvalidRegistrationSchemeIdentifierLength &&
                registrationSchemeIdentifier.Length != 3)
            {
                throw new ArgumentException(
                    "Registration scheme identifier must contain exactly 3 characters.",
                    nameof(options));
            }

            if (!options.AllowInvalidRegistrationCountryLength &&
                registrationCountry.Length != 2)
            {
                throw new ArgumentException(
                    "Registration country must contain exactly 2 characters.",
                    nameof(options));
            }

            if (!options.AllowEmptyRegistrationReference &&
                string.IsNullOrWhiteSpace(registrationReference) &&
                !options.OmitRegistrationReference)
            {
                throw new ArgumentException(
                    "Registration reference is required.",
                    nameof(options));
            }

            if (options.IncludeRegistrationStateOrProvince &&
                !string.IsNullOrEmpty(options.RegistrationStateOrProvince) &&
                options.RegistrationStateOrProvince.Length > 128)
            {
                throw new ArgumentException(
                    "Registration state or province must not exceed 128 characters.",
                    nameof(options));
            }
        }

        private static Asn1Encodable CreatePrintableOrUtf8String(string? value,
                                                                 bool encodeAsUtf8String)
        {
            string normalizedValue = value?.Trim() ?? string.Empty;

            return encodeAsUtf8String
                ? new DerUtf8String(normalizedValue)
                : new DerPrintableString(normalizedValue);
        }

        private static Asn1Encodable CreateRegistrationReference(CabfOrganizationIdentifierExtensionOptions options)
        {
            string value = options.RegistrationReference?.Trim() ?? string.Empty;

            return options.EncodeRegistrationReferenceAsPrintableString
                ? new DerPrintableString(value)
                : new DerUtf8String(value);
        }
    }
}