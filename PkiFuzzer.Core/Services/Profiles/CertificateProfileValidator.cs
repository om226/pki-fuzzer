using PkiFuzzer.Core.Constants.Certificates;
using PkiFuzzer.Core.Constants.Crypto;
using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Models.KeyTypes.Ec;
using PkiFuzzer.Core.Models.Profiles;

namespace PkiFuzzer.Core.Services.Profiles
{
    public sealed class CertificateProfileValidator : Interfaces.Profiles.ICertificateProfileValidator
    {
        private static readonly HashSet<string> SupportedKeyTypes = new(StringComparer.OrdinalIgnoreCase)
        {
            KeyTypeCodes.RSA,
            KeyTypeCodes.EC,
            KeyTypeCodes.MLDSA,
            KeyTypeCodes.SLHDSA,
            KeyTypeCodes.MLKEM,
        };

        public CertificateProfileValidationResult Validate(CertificateProfileDefinition profile)
        {
            ArgumentNullException.ThrowIfNull(profile);

            CertificateProfileValidationResult result = new();

            ValidateHeader(profile, result);
            ValidateOutput(profile, result);
            ValidateKeyOptions(profile, result);
            ValidateValidity(profile, result);
            ValidateSubject(profile, result);
            ValidateExtensions(profile, result);

            return result;
        }

        private static void ValidateHeader(CertificateProfileDefinition profile, CertificateProfileValidationResult result)
        {
            if (profile.SchemaVersion != 1)
            {
                result.AddError($"Unsupported profile schema version '{profile.SchemaVersion}'. Supported version is 1.");
            }

            if (!Enum.IsDefined(profile.ComplianceLevel))
            {
                result.AddError($"Unsupported compliance level '{profile.ComplianceLevel}'.");
            }

            if (string.IsNullOrWhiteSpace(profile.ProfileCode))
            {
                result.AddError("Profile code is required.");
            }

            if (string.IsNullOrWhiteSpace(profile.DisplayName))
            {
                result.AddError("Display name is required.");
            }
        }

        private static void ValidateOutput(CertificateProfileDefinition profile, CertificateProfileValidationResult result)
        {
            if (!Enum.TryParse(profile.Output.DefaultOutputMode, ignoreCase: true, out CertificateOutputMode _))
            {
                result.AddError($"Unsupported default output mode '{profile.Output.DefaultOutputMode}'.");
            }

            if (!profile.Output.GenerateCsr && !profile.Output.GenerateCertificate)
            {
                result.AddError("At least one output must be enabled: CSR or certificate.");
            }
        }

        private static void ValidateKeyOptions(CertificateProfileDefinition profile, CertificateProfileValidationResult result)
        {
            if (profile.Key.AllowedKeyTypes.Count == 0)
            {
                result.AddError("At least one allowed key type is required.");
            }

            foreach (var keyType in from string keyType in profile.Key.AllowedKeyTypes
                                    where !SupportedKeyTypes.Contains(keyType)
                                    select keyType)
            {
                result.AddError($"Unsupported key type '{keyType}'.");
            }

            if (!profile.Key.AllowedKeyTypes.Any(x => string.Equals(x, profile.Key.DefaultKeyType, StringComparison.OrdinalIgnoreCase)))
            {
                result.AddError($"Default key type '{profile.Key.DefaultKeyType}' must be present in allowedKeyTypes.");
            }

            if (profile.Key.Rsa.DefaultKeySize <= 0)
            {
                result.AddError("RSA default key size must be greater than zero.");
            }

            if (profile.Key.Rsa.AllowedKeySizes.Count > 0 && !profile.Key.Rsa.AllowedKeySizes.Contains(profile.Key.Rsa.DefaultKeySize))
            {
                result.AddError($"RSA default key size '{profile.Key.Rsa.DefaultKeySize}' must be present in allowedKeySizes.");
            }

            if (!string.IsNullOrWhiteSpace(profile.Key.Ec.DefaultCurve))
            {
                try
                {
                    _ = EcCurveCatalog.GetByCode(profile.Key.Ec.DefaultCurve);
                }
                catch (Exception ex)
                {
                    result.AddError(ex.Message);
                }
            }
        }

        private static void ValidateValidity(CertificateProfileDefinition profile, CertificateProfileValidationResult result)
        {
            if (profile.Validity.DefaultDays <= 0)
            {
                result.AddError("Default validity in days must be greater than zero.");
            }

            if (profile.Validity.MaximumDays is not null && profile.Validity.DefaultDays > profile.Validity.MaximumDays)
            {
                result.AddError("Default validity in days must not exceed maximum validity in days.");
            }
        }

        private static void ValidateSubject(CertificateProfileDefinition profile, CertificateProfileValidationResult result)
        {
            if (!Enum.TryParse(profile.Subject.Mode, ignoreCase: true, out SubjectMode _))
            {
                result.AddError($"Unsupported subject mode '{profile.Subject.Mode}'.");
            }

            foreach (CertificateProfileSubjectFieldDefinition field in profile.Subject.Defaults)
            {
                if (string.IsNullOrWhiteSpace(field.Oid))
                {
                    result.AddError("Each default subject field must contain an OID.");
                }

                if (!Enum.TryParse(field.Encoding, ignoreCase: true, out SubjectFieldEncoding _))
                {
                    result.AddError($"Unsupported subject field encoding '{field.Encoding}'.");
                }

                if (!Enum.TryParse(field.MultipleValueMode, ignoreCase: true, out SubjectMultipleValueMode _))
                {
                    result.AddError($"Unsupported subject multiple value mode '{field.MultipleValueMode}'.");
                }
            }
        }

        private static void ValidateExtensions(CertificateProfileDefinition profile, CertificateProfileValidationResult result)
        {
            HashSet<string> seenCodes = new(StringComparer.OrdinalIgnoreCase);

            foreach (string? extensionCode in profile.Extensions.Select(e => e.Code))
            {
                if (string.IsNullOrWhiteSpace(extensionCode))
                {
                    result.AddError("Each extension must contain a code.");
                    continue;
                }

                try
                {
                    _ = X509ExtensionCatalog.GetByCode(extensionCode);
                }
                catch (Exception ex)
                {
                    result.AddError(ex.Message);
                }

                if (!seenCodes.Add(extensionCode))
                {
                    result.AddWarning($"Extension '{extensionCode}' appears more than once.");
                }
            }
        }
    }
}
