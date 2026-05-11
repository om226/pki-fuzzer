using Microsoft.AspNetCore.Components;
using PkiFuzzer.Core.Constants.Certificates;
using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;
using PkiFuzzer.Core.Utils;

namespace PkiFuzzer.Web.Components.CertificateGenerator.Extensions.Editors
{
    public partial class CrlDistributionPointsExtensionEditor
    {
        [Parameter]
        public CrlDistributionPointsExtensionOptions Model { get; set; } = default!;

        private CrlDistributionPointNameMode _nameMode = CrlDistributionPointNameMode.FullName;
        private GeneralNameKind _fullNameKind = GeneralNameKind.UniformResourceIdentifier;
        private GeneralNameKind _crlIssuerKind = GeneralNameKind.DirectoryName;

        private string? _fullNameValue;
        private string? _relativeNameFieldText;
        private string? _relativeNameValue;
        private string? _crlIssuerValue;
        private string? _error;

        private SubjectFieldOption? _relativeNameField;

        private SubjectFieldEncoding _relativeNameEncoding =
            SubjectFieldEncoding.Utf8String;

        private readonly List<CrlReasonFlag> _selectedReasons = [];
        private readonly List<GeneralNameEntry> _crlIssuerNames = [];

        private bool AddDistributionPointDisabled => _nameMode switch
        {
            CrlDistributionPointNameMode.FullName =>
                !Model.AllowEmptyFullName && string.IsNullOrWhiteSpace(_fullNameValue),

            CrlDistributionPointNameMode.NameRelativeToCrlIssuer =>
                string.IsNullOrWhiteSpace(GetRelativeNameOid()) ||
                (!Model.AllowEmptyRelativeNameValue && string.IsNullOrWhiteSpace(_relativeNameValue)),

            CrlDistributionPointNameMode.Omitted =>
                !Model.AllowDistributionPointWithoutName,

            _ => true
        };

        private string FullNameValueLabel => _fullNameKind switch
        {
            GeneralNameKind.UniformResourceIdentifier => "CRL URI",
            GeneralNameKind.DnsName => "DNS name",
            GeneralNameKind.Rfc822Name => "Email address",
            GeneralNameKind.DirectoryName => "Directory name",
            GeneralNameKind.IPAddress => "IP address",
            GeneralNameKind.RegisteredID => "Registered OID",
            _ => "Value"
        };

        private string FullNameValuePlaceholder => _fullNameKind switch
        {
            GeneralNameKind.UniformResourceIdentifier => "http://example.test/example.crl",
            GeneralNameKind.DnsName => "crl.example.test",
            GeneralNameKind.Rfc822Name => "crl@example.test",
            GeneralNameKind.DirectoryName => "CN=CRL Distribution Point,O=Example,C=RO",
            GeneralNameKind.IPAddress => "192.0.2.1",
            GeneralNameKind.RegisteredID => "1.2.3.4.5",
            _ => "Value"
        };

        private string CrlIssuerValuePlaceholder => _crlIssuerKind switch
        {
            GeneralNameKind.DirectoryName => "CN=CRL Issuer,O=Example,C=RO",
            GeneralNameKind.UniformResourceIdentifier => "http://example.test/crl-issuer",
            GeneralNameKind.DnsName => "crl-issuer.example.test",
            GeneralNameKind.Rfc822Name => "crl-issuer@example.test",
            GeneralNameKind.IPAddress => "192.0.2.1",
            GeneralNameKind.RegisteredID => "1.2.3.4.5",
            _ => "Value"
        };

        private void OnNameModeChanged(CrlDistributionPointNameMode value)
        {
            _nameMode = value;
            _error = null;
        }

        private void OnFullNameKindChanged(GeneralNameKind value)
        {
            _fullNameKind = value;
            _fullNameValue = null;
            _error = null;
        }

        private void OnFullNameValueChanged(string? value)
        {
            _fullNameValue = value;
            _error = null;
        }

        private void OnRelativeNameValueChanged(string? value)
        {
            _relativeNameValue = value;
            _error = null;
        }

        private void OnRelativeNameEncodingChanged(SubjectFieldEncoding value)
        {
            _relativeNameEncoding = value;
            _error = null;
        }

        private void OnCrlIssuerKindChanged(GeneralNameKind value)
        {
            _crlIssuerKind = value;
            _crlIssuerValue = null;
            _error = null;
        }

        private void OnCrlIssuerValueChanged(string? value)
        {
            _crlIssuerValue = value;
            _error = null;
        }

        private static Task<IEnumerable<SubjectFieldOption>> SearchSubjectFieldsAsync(string value,
                                                                                      CancellationToken cancellationToken)
        {
            IEnumerable<SubjectFieldOption> result = SubjectFieldCatalog.PredefinedFields;

            if (!string.IsNullOrWhiteSpace(value))
            {
                string searchValue = value.Trim();

                result = result.Where(item =>
                    item.DisplayName.Contains(searchValue, StringComparison.OrdinalIgnoreCase) ||
                    item.Code.Contains(searchValue, StringComparison.OrdinalIgnoreCase) ||
                    item.Oid.Contains(searchValue, StringComparison.OrdinalIgnoreCase));

                if (ObjectIdentifierUtils.IsValidOid(searchValue) &&
                    !SubjectFieldCatalog.PredefinedFields.Any(item =>
                        string.Equals(
                            item.Oid,
                            ObjectIdentifierUtils.Normalize(searchValue),
                            StringComparison.Ordinal)))
                {
                    string normalizedOid = ObjectIdentifierUtils.Normalize(searchValue);

                    result = result.Prepend(new SubjectFieldOption
                    {
                        Code = normalizedOid,
                        DisplayName = $"Custom OID: {normalizedOid}",
                        Oid = normalizedOid
                    });
                }
            }

            return Task.FromResult(result);
        }

        private static string FormatSubjectField(SubjectFieldOption? item)
        {
            return item is null
                ? string.Empty
                : $"{item.DisplayName}";
        }

        private void OnRelativeNameFieldChanged(SubjectFieldOption? item)
        {
            _relativeNameField = item;
            _relativeNameFieldText = item?.Oid;
            _error = null;
        }

        private void OnRelativeNameFieldTextChanged(string? value)
        {
            _relativeNameFieldText = value;
            _error = null;

            if (string.IsNullOrWhiteSpace(value))
            {
                _relativeNameField = null;
            }
        }

        private void OnReasonChanged(CrlReasonFlag reason, bool selected)
        {
            if (selected)
            {
                if (!_selectedReasons.Contains(reason))
                {
                    _selectedReasons.Add(reason);
                }
            }
            else
            {
                _selectedReasons.Remove(reason);
            }

            _error = null;
        }

        private void AddCrlIssuerName()
        {
            if (string.IsNullOrWhiteSpace(_crlIssuerValue))
            {
                return;
            }

            _crlIssuerNames.Add(new GeneralNameEntry
            {
                Kind = _crlIssuerKind,
                Value = _crlIssuerValue.Trim()
            });

            _crlIssuerValue = null;
        }

        private void RemoveCrlIssuerName(GeneralNameEntry name)
        {
            _crlIssuerNames.Remove(name);
        }

        private void AddDistributionPoint()
        {
            _error = null;

            if (AddDistributionPointDisabled)
            {
                _error = "Required distribution point data is missing.";
                return;
            }

            CrlDistributionPointEntry entry = new()
            {
                NameMode = _nameMode,
                Reasons = [.. _selectedReasons],
                CrlIssuerNames = [.. _crlIssuerNames]
            };

            if (_nameMode == CrlDistributionPointNameMode.FullName)
            {
                entry.FullNameNames =
                [
                    new GeneralNameEntry
                {
                    Kind = _fullNameKind,
                    Value = _fullNameValue?.Trim() ?? string.Empty
                }
                ];
            }

            if (_nameMode == CrlDistributionPointNameMode.NameRelativeToCrlIssuer)
            {
                string? oid = GetRelativeNameOid();

                if (string.IsNullOrWhiteSpace(oid))
                {
                    _error = "Relative name OID is required.";
                    return;
                }

                entry.RelativeNameOid = ObjectIdentifierUtils.Normalize(oid);
                entry.RelativeNameDisplayName =
                    _relativeNameField?.DisplayName ?? $"Custom OID: {entry.RelativeNameOid}";
                entry.RelativeNameValue = _relativeNameValue?.Trim() ?? string.Empty;
                entry.RelativeNameEncoding = _relativeNameEncoding;
            }

            Model.DistributionPoints.Add(entry);

            ClearCurrentInput();
        }

        private string? GetRelativeNameOid()
        {
            if (_relativeNameField is not null)
            {
                return _relativeNameField.Oid;
            }

            if (ObjectIdentifierUtils.IsValidOid(_relativeNameFieldText))
            {
                return ObjectIdentifierUtils.Normalize(_relativeNameFieldText!);
            }

            return null;
        }

        private void RemoveDistributionPoint(CrlDistributionPointEntry distributionPoint)
        {
            Model.DistributionPoints.Remove(distributionPoint);
        }

        private void ClearCurrentInput()
        {
            _fullNameValue = null;
            _relativeNameFieldText = null;
            _relativeNameField = null;
            _relativeNameValue = null;
            _selectedReasons.Clear();
            _crlIssuerNames.Clear();
            _crlIssuerValue = null;
            _error = null;
        }

        private static string GetReasonLabel(CrlReasonFlag reason)
        {
            return reason switch
            {
                CrlReasonFlag.Unused => "unused",
                CrlReasonFlag.KeyCompromise => "keyCompromise",
                CrlReasonFlag.CaCompromise => "cACompromise",
                CrlReasonFlag.AffiliationChanged => "affiliationChanged",
                CrlReasonFlag.Superseded => "superseded",
                CrlReasonFlag.CessationOfOperation => "cessationOfOperation",
                CrlReasonFlag.CertificateHold => "certificateHold",
                CrlReasonFlag.PrivilegeWithdrawn => "privilegeWithdrawn",
                CrlReasonFlag.AaCompromise => "aACompromise",
                _ => reason.ToString()
            };
        }

        private static string GetDistributionPointNameSummary(CrlDistributionPointEntry entry)
        {
            return entry.NameMode switch
            {
                CrlDistributionPointNameMode.FullName =>
                    entry.FullNameNames.Count == 0
                        ? "-"
                        : string.Join(", ", entry.FullNameNames.Select(name => $"{name.Kind}: {name.Value}")),

                CrlDistributionPointNameMode.NameRelativeToCrlIssuer =>
                    $"{entry.RelativeNameDisplayName ?? entry.RelativeNameOid}: {entry.RelativeNameValue}",

                CrlDistributionPointNameMode.Omitted =>
                    "-",

                _ => "-"
            };
        }

        private static string GetReasonsSummary(CrlDistributionPointEntry entry)
        {
            return entry.Reasons.Count == 0
                ? "-"
                : string.Join(", ", entry.Reasons.Select(GetReasonLabel));
        }

        private static string GetCrlIssuerSummary(CrlDistributionPointEntry entry)
        {
            return entry.CrlIssuerNames.Count == 0
                ? "-"
                : string.Join(", ", entry.CrlIssuerNames.Select(name => $"{name.Kind}: {name.Value}"));
        }
    }
}
