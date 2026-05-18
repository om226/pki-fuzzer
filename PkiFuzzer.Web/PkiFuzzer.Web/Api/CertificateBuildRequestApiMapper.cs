using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Interfaces.KeyGeneration;
using PkiFuzzer.Core.Models;
using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Models.KeyFuzzing;
using PkiFuzzer.Core.Models.KeyGeneration;
using PkiFuzzer.Core.Models.KeyTypes;
using PkiFuzzer.Core.Models.KeyTypes.Ec;
using PkiFuzzer.Web.Api.Models;
using PkiFuzzer.Web.Interfaces.Api;

namespace PkiFuzzer.Web.Api;

public sealed class CertificateBuildRequestApiMapper(ISupportedKeyRegistry keyRegistry,
                                                     IX509SubjectGenerator subjectGenerator) : ICertificateBuildRequestApiMapper
{
    public void ApplyOverrides(
        CertificateBuildRequest request,
        CertificateGenerationOverridesApiModel? overrides)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (overrides is null)
        {
            EnsureSubject(request);
            return;
        }

        ApplyOutputMode(request, overrides.OutputMode);
        ApplyKey(request, overrides.Key);
        ApplySubject(request, overrides.Subject);
        ApplyValidity(request, overrides.Validity);
        ApplySignatureAlgorithms(request, overrides.Signature);
        ApplyCsrOptions(request, overrides.Csr);
        ApplySerialNumber(request, overrides.SerialNumber);
        ApplyCaSigning(request, overrides.CaSigning);
        ApplyMalformedKeyEncoding(request, overrides.MalformedKeyEncoding);

        EnsureSubject(request);
    }

    private static void ApplyOutputMode(CertificateBuildRequest request, string? outputMode)
    {
        if (string.IsNullOrWhiteSpace(outputMode))
        {
            return;
        }

        request.OutputMode = ParseEnum<CertificateOutputMode>(
            outputMode,
            nameof(outputMode));
    }

    private void ApplyKey(CertificateBuildRequest request, ApiKeyOptions? key)
    {
        if (key is null)
        {
            return;
        }

        ApplyKeyTypeOverride(request, key);
        ApplyKeySpecOverrides(request.KeyGenSpec, key);
        EnsureOutputModeSupportsSelectedKey(request);
    }

    private void ApplyKeyTypeOverride(CertificateBuildRequest request, ApiKeyOptions key)
    {
        if (string.IsNullOrWhiteSpace(key.KeyType))
        {
            return;
        }

        request.KeyType = ResolveKeyType(key.KeyType);
        request.KeyGenSpec = request.KeyType.CreateDefaultKeyGenSpec();
    }

    private static void ApplyKeySpecOverrides(KeyGenSpecBase? keyGenSpec, ApiKeyOptions key)
    {
        if (keyGenSpec is null)
        {
            return;
        }

        switch (keyGenSpec)
        {
            case RsaKeyGenSpec rsa:
                ApplyRsaKeyOptions(rsa, key);
                break;

            case EcKeyGenSpec ec:
                ApplyEcKeyOptions(ec, key);
                break;

            case MlDsaKeyGenSpec mlDsa:
                ApplyMlDsaKeyOptions(mlDsa, key);
                break;

            case MlKemKeyGenSpec mlKem:
                ApplyMlKemKeyOptions(mlKem, key);
                break;

            case SlhDsaKeyGenSpec slhDsa:
                ApplySlhDsaKeyOptions(slhDsa, key);
                break;
        }
    }

    private static void ApplyRsaKeyOptions(RsaKeyGenSpec rsa, ApiKeyOptions key)
    {
        if (key.RsaKeySize.HasValue)
        {
            rsa.KeySize = key.RsaKeySize.Value;
        }
    }

    private static void ApplyEcKeyOptions(EcKeyGenSpec ec, ApiKeyOptions key)
    {
        if (!string.IsNullOrWhiteSpace(key.EcNamedCurve))
        {
            ec.NamedCurve = key.EcNamedCurve;
        }

        if (!string.IsNullOrWhiteSpace(key.EcParameterEncoding))
        {
            ec.ParameterEncoding = ParseEnum<EcParameterEncoding>(
                key.EcParameterEncoding,
                nameof(key.EcParameterEncoding));
        }
    }

    private static void ApplyMlDsaKeyOptions(MlDsaKeyGenSpec mlDsa, ApiKeyOptions key)
    {
        if (!string.IsNullOrWhiteSpace(key.MlDsaParameterSet))
        {
            mlDsa.ParameterSet = key.MlDsaParameterSet;
        }
    }

    private static void ApplyMlKemKeyOptions(MlKemKeyGenSpec mlKem, ApiKeyOptions key)
    {
        if (!string.IsNullOrWhiteSpace(key.MlKemParameterSet))
        {
            mlKem.ParameterSet = key.MlKemParameterSet;
        }
    }

    private static void ApplySlhDsaKeyOptions(SlhDsaKeyGenSpec slhDsa, ApiKeyOptions key)
    {
        if (!string.IsNullOrWhiteSpace(key.SlhDsaParameterSet))
        {
            slhDsa.ParameterSet = key.SlhDsaParameterSet;
        }
    }

    private static void EnsureOutputModeSupportsSelectedKey(CertificateBuildRequest request)
    {
        if (request.KeyType is not { SupportsSigning: false })
        {
            return;
        }

        if (request.OutputMode is not CertificateOutputMode.CsrOnly and not CertificateOutputMode.SelfSignedCertificate)
        {
            return;
        }

        request.OutputMode = CertificateOutputMode.CaSignedCertificate;
        request.CsrSignatureAlgorithm = null;
    }

    private void ApplySubject(CertificateBuildRequest request, ApiSubjectOptions? subject)
    {
        if (subject is null)
        {
            return;
        }

        CertificateSubjectOptions subjectOptions = new()
        {
            Mode = string.IsNullOrWhiteSpace(subject.Mode)
                ? SubjectMode.Normal
                : ParseEnum<SubjectMode>(subject.Mode, nameof(subject.Mode)),
            Fields = [.. subject.Fields.Select(MapSubjectField)]
        };

        request.SubjectOptions = subjectOptions;
        request.Subject = subjectGenerator.ConstructSubject(subjectOptions);
    }

    private static SubjectFieldEntry MapSubjectField(ApiSubjectField field)
    {
        if (string.IsNullOrWhiteSpace(field.Oid))
        {
            throw new ArgumentException("Subject field OID is required.");
        }

        return new SubjectFieldEntry
        {
            Oid = field.Oid.Trim(),
            DisplayName = string.IsNullOrWhiteSpace(field.DisplayName)
                ? field.Oid.Trim()
                : field.DisplayName.Trim(),
            Values = [.. field.Values.Where(x => !string.IsNullOrWhiteSpace(x))],
            MultipleValueMode = string.IsNullOrWhiteSpace(field.MultipleValueMode)
                ? SubjectMultipleValueMode.MultipleFieldInstances
                : ParseEnum<SubjectMultipleValueMode>(
                    field.MultipleValueMode,
                    nameof(field.MultipleValueMode)),
            Encoding = string.IsNullOrWhiteSpace(field.Encoding)
                ? SubjectFieldEncoding.Default
                : ParseEnum<SubjectFieldEncoding>(
                    field.Encoding,
                    nameof(field.Encoding))
        };
    }

    private static void ApplyValidity(CertificateBuildRequest request, ApiValidityOptions? validity)
    {
        if (validity is null)
        {
            return;
        }

        DateTime startDate = validity.StartDate ?? request.Validity.StartDate;
        DateTime endDate;

        if (validity.EndDate.HasValue)
        {
            endDate = validity.EndDate.Value;
        }
        else
        {
            endDate = startDate;

            if (validity.Years.HasValue)
            {
                endDate = endDate.AddYears(validity.Years.Value);
            }

            if (validity.Months.HasValue)
            {
                endDate = endDate.AddMonths(validity.Months.Value);
            }

            if (validity.Days.HasValue)
            {
                endDate = endDate.AddDays(validity.Days.Value);
            }

            if (!validity.Years.HasValue &&
                !validity.Months.HasValue &&
                !validity.Days.HasValue)
            {
                endDate = request.Validity.EndDate;
            }
        }

        request.Validity = new CertificateValidityOptions
        {
            StartDate = NormalizeDateTime(startDate),
            EndDate = NormalizeDateTime(endDate)
        };
    }

    private static DateTime NormalizeDateTime(DateTime value)
    {
        return value.Kind switch
        {
            DateTimeKind.Utc => value,
            DateTimeKind.Local => value.ToUniversalTime(),
            _ => DateTime.SpecifyKind(value, DateTimeKind.Utc)
        };
    }

    private static void ApplySignatureAlgorithms(CertificateBuildRequest request,
                                                 ApiSignatureOptions? signature)
    {
        if (signature is null || request.KeyType is null || request.KeyGenSpec is null)
        {
            return;
        }

        IReadOnlyList<SignatureAlgorithmOption> algorithms =
            request.KeyType.GetSupportedSignatureAlgorithms(request.KeyGenSpec);

        if (!string.IsNullOrWhiteSpace(signature.CsrSignatureAlgorithmCode))
        {
            request.CsrSignatureAlgorithm = ResolveSignatureAlgorithm(
                algorithms,
                signature.CsrSignatureAlgorithmCode,
                allowedForCsr: true,
                allowedForCertificate: false);
        }

        if (!string.IsNullOrWhiteSpace(signature.CertificateSignatureAlgorithmCode))
        {
            request.CertificateSignatureAlgorithm = ResolveSignatureAlgorithm(
                algorithms,
                signature.CertificateSignatureAlgorithmCode,
                allowedForCsr: false,
                allowedForCertificate: true);
        }
    }

    private static SignatureAlgorithmOption ResolveSignatureAlgorithm(
        IReadOnlyList<SignatureAlgorithmOption> algorithms,
        string code,
        bool allowedForCsr,
        bool allowedForCertificate)
    {
        SignatureAlgorithmOption? option = algorithms.FirstOrDefault(x =>
            string.Equals(x.Code, code, StringComparison.OrdinalIgnoreCase)) ?? throw new ArgumentOutOfRangeException(
                nameof(code),
                code,
                $"Unsupported signature algorithm '{code}'.");

        if (allowedForCsr && !option.AllowedForCsr)
        {
            throw new ArgumentOutOfRangeException(
                nameof(code),
                code,
                $"Signature algorithm '{code}' is not allowed for CSR generation.");
        }

        if (allowedForCertificate && !option.AllowedForCertificate)
        {
            throw new ArgumentOutOfRangeException(
                nameof(code),
                code,
                $"Signature algorithm '{code}' is not allowed for certificate generation.");
        }

        return option;
    }

    private static void ApplyCsrOptions(CertificateBuildRequest request,
                                        ApiCsrOptions? csr)
    {
        if (csr is null)
        {
            return;
        }

        if (csr.GenerateCsr.HasValue)
        {
            request.GenerateCsr = csr.GenerateCsr.Value;
        }

        if (csr.IncludeExtensionsInCsr.HasValue)
        {
            request.IncludeExtensionsInCsr = csr.IncludeExtensionsInCsr.Value;
        }
    }

    private static void ApplySerialNumber(
        CertificateBuildRequest request,
        ApiSerialNumberOptions? serialNumber)
    {
        if (serialNumber is null)
        {
            return;
        }

        if (!string.IsNullOrWhiteSpace(serialNumber.Mode))
        {
            request.SerialNumberOptions.Mode = ParseEnum<CertificateSerialNumberMode>(
                serialNumber.Mode,
                nameof(serialNumber.Mode));
        }

        if (serialNumber.RandomLengthBytes.HasValue)
        {
            request.SerialNumberOptions.RandomLengthBytes =
                serialNumber.RandomLengthBytes.Value;
        }

        if (serialNumber.AllowHighBitSet.HasValue)
        {
            request.SerialNumberOptions.AllowHighBitSet =
                serialNumber.AllowHighBitSet.Value;
        }

        if (!string.IsNullOrWhiteSpace(serialNumber.CustomHexValue))
        {
            request.SerialNumberOptions.CustomHexValue =
                serialNumber.CustomHexValue;
        }

        if (!string.IsNullOrWhiteSpace(serialNumber.CustomDecimalValue))
        {
            request.SerialNumberOptions.CustomDecimalValue =
                serialNumber.CustomDecimalValue;
        }
    }

    private void ApplyCaSigning(
        CertificateBuildRequest request,
        ApiCaSigningOptions? caSigning)
    {
        if (caSigning is null)
        {
            return;
        }

        if (!string.IsNullOrWhiteSpace(caSigning.IssuerSourceMode))
        {
            request.CaSigning.IssuerSourceMode =
                ParseEnum<CertificateIssuerSourceMode>(
                    caSigning.IssuerSourceMode,
                    nameof(caSigning.IssuerSourceMode));
        }

        if (!string.IsNullOrWhiteSpace(caSigning.UploadedCaPkcs12FileName))
        {
            request.CaSigning.UploadedCaPkcs12FileName =
                caSigning.UploadedCaPkcs12FileName;
        }

        if (!string.IsNullOrWhiteSpace(caSigning.UploadedCaPkcs12Base64))
        {
            request.CaSigning.UploadedCaPkcs12Content =
                Convert.FromBase64String(caSigning.UploadedCaPkcs12Base64);
        }

        if (caSigning.UploadedCaPkcs12Password is not null)
        {
            request.CaSigning.UploadedCaPkcs12Password =
                caSigning.UploadedCaPkcs12Password;
        }

        if (!string.IsNullOrWhiteSpace(caSigning.IssuerKeyType))
        {
            request.CaSigning.IssuerKeyType =
                ResolveKeyType(caSigning.IssuerKeyType);
        }
    }

    private static void ApplyMalformedKeyEncoding(
        CertificateBuildRequest request,
        ApiMalformedKeyEncodingOptions? malformed)
    {
        if (malformed is null)
        {
            return;
        }

        if (malformed.Enabled.HasValue)
        {
            request.MalformedKeyEncoding.Enabled = malformed.Enabled.Value;
        }

        if (!string.IsNullOrWhiteSpace(malformed.Targets))
        {
            request.MalformedKeyEncoding.Targets =
                ParseEnum<MalformedKeyEncodingTargets>(
                    malformed.Targets,
                    nameof(malformed.Targets));
        }

        if (!string.IsNullOrWhiteSpace(malformed.SubjectPublicKeyInfoMode))
        {
            request.MalformedKeyEncoding.SubjectPublicKeyInfoMode =
                ParseEnum<MalformedSubjectPublicKeyInfoMode>(
                    malformed.SubjectPublicKeyInfoMode,
                    nameof(malformed.SubjectPublicKeyInfoMode));
        }
    }

    private void EnsureSubject(CertificateBuildRequest request)
    {
        if (request.Subject is not null)
        {
            return;
        }

        request.Subject = subjectGenerator.ConstructSubject(request.SubjectOptions);
    }

    private KeyTypeBase ResolveKeyType(string keyTypeCode)
    {
        KeyTypeBase? keyType = keyRegistry.GetSupportedKeys().FirstOrDefault(x =>
            string.Equals(x.Code, keyTypeCode, StringComparison.OrdinalIgnoreCase));

        return keyType ?? throw new ArgumentOutOfRangeException(
            nameof(keyTypeCode),
            keyTypeCode,
            $"Unsupported key type '{keyTypeCode}'. Supported values: {string.Join(", ", keyRegistry.GetSupportedKeys().Select(x => x.Code))}.");
    }

    private static TEnum ParseEnum<TEnum>(string value, string parameterName)
        where TEnum : struct, Enum
    {
        if (Enum.TryParse(value, ignoreCase: true, out TEnum parsed))
        {
            return parsed;
        }

        throw new ArgumentOutOfRangeException(
            parameterName,
            value,
            $"Unsupported {typeof(TEnum).Name} value '{value}'. Supported values: {string.Join(", ", Enum.GetNames<TEnum>())}.");
    }
}