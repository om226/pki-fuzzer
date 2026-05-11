using Microsoft.AspNetCore.Components;
using MudBlazor;
using PkiFuzzer.Core.Constants.Certificates;
using PkiFuzzer.Core.Constants.Oid;
using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;
using PkiFuzzer.Core.Utils;

namespace PkiFuzzer.Web.Components.CertificateGenerator.Extensions.Editors
{
    public partial class GeneralNamesExtensionEditor
    {
        [Parameter]
        public GeneralNamesExtensionOptionsBase Model { get; set; } = default!;

        private const string ExampleEmailAddress = "user@example.test";
        private GeneralNameKind _kind = GeneralNameKind.DnsName;

        private string? _value;
        private string? _otherNameTypeSearchText;
        private string? _otherNameTypeOid;
        private string? _ediPartyNameAssigner;
        private string? _ediPartyName;
        private string? _error;

        private OtherNameTypeCatalogItem? _selectedOtherNameType;

        private SubjectFieldEncoding _otherNameEncoding =
            SubjectFieldEncoding.Utf8String;

        private SubjectFieldEncoding _ediPartyNameAssignerEncoding =
            SubjectFieldEncoding.Utf8String;

        private SubjectFieldEncoding _ediPartyNameEncoding =
            SubjectFieldEncoding.Utf8String;

        private bool AddNameDisabled => _kind switch
        {
            GeneralNameKind.OtherName =>
                string.IsNullOrWhiteSpace(GetSelectedOtherNameTypeOid()) ||
                (!Model.AllowEmptyGeneralNameValues && string.IsNullOrWhiteSpace(_value)),

            GeneralNameKind.EdiPartyName =>
                string.IsNullOrWhiteSpace(_ediPartyName),

            GeneralNameKind.RegisteredID =>
                string.IsNullOrWhiteSpace(_value),

            GeneralNameKind.IPAddress =>
                string.IsNullOrWhiteSpace(_value),

            GeneralNameKind.X400Address =>
                string.IsNullOrWhiteSpace(_value),

            _ => !Model.AllowEmptyGeneralNameValues && string.IsNullOrWhiteSpace(_value)
        };

        private bool UsesFixedEncoding => _kind is
            GeneralNameKind.Rfc822Name or
            GeneralNameKind.DnsName or
            GeneralNameKind.UniformResourceIdentifier or
            GeneralNameKind.IPAddress or
            GeneralNameKind.RegisteredID or
            GeneralNameKind.DirectoryName;

        private string FixedEncodingHelpText => _kind switch
        {
            GeneralNameKind.Rfc822Name => "rfc822Name is encoded as IA5String.",
            GeneralNameKind.DnsName => "dNSName is encoded as IA5String.",
            GeneralNameKind.UniformResourceIdentifier => "uniformResourceIdentifier is encoded as IA5String.",
            GeneralNameKind.IPAddress => "iPAddress is encoded as an OCTET STRING.",
            GeneralNameKind.RegisteredID => "registeredID is encoded as OBJECT IDENTIFIER.",
            GeneralNameKind.DirectoryName => "directoryName is encoded as X.500 Name.",
            _ => string.Empty
        };

        private string ValueLabel => _kind switch
        {
            GeneralNameKind.Rfc822Name => "Email address",
            GeneralNameKind.DnsName => "DNS name",
            GeneralNameKind.X400Address => "x400Address DER HEX",
            GeneralNameKind.DirectoryName => "Directory name",
            GeneralNameKind.UniformResourceIdentifier => "URI",
            GeneralNameKind.IPAddress => "IP address",
            GeneralNameKind.RegisteredID => "Registered OID",
            _ => "Value"
        };

        private string ValuePlaceholder => _kind switch
        {
            GeneralNameKind.Rfc822Name => ExampleEmailAddress,
            GeneralNameKind.DnsName => "example.test",
            GeneralNameKind.X400Address => "30...",
            GeneralNameKind.DirectoryName => "CN=Directory Name,O=Example,C=RO",
            GeneralNameKind.UniformResourceIdentifier => "https://example.test/path",
            GeneralNameKind.IPAddress => "192.0.2.1 or 2001:db8::1",
            GeneralNameKind.RegisteredID => "1.2.3.4.5",
            _ => "Value"
        };

        private string OtherNameValuePlaceholder
        {
            get
            {
                string? oid = GetSelectedOtherNameTypeOid();

                if (oid == SubjectAlternativeNameObjectIdentifiers.MicrosoftUserPrincipalName.Id)
                {
                    return ExampleEmailAddress;
                }

                if (oid == SubjectAlternativeNameObjectIdentifiers.XmppAddress.Id)
                {
                    return ExampleEmailAddress;
                }

                if (oid == SubjectAlternativeNameObjectIdentifiers.SmtpUtf8Mailbox.Id)
                {
                    return ExampleEmailAddress;
                }

                if (oid == SubjectAlternativeNameObjectIdentifiers.DnsSrv.Id)
                {
                    return "_service.example.test";
                }

                if (oid == SubjectAlternativeNameObjectIdentifiers.NaiRealm.Id)
                {
                    return "example.test";
                }

                if (oid == SubjectAlternativeNameObjectIdentifiers.MacAddress.Id)
                {
                    return "00-11-22-33-44-55";
                }

                return "OtherName value";
            }
        }

        private void OnAllowEmptyValuesChanged(bool value)
        {
            Model.AllowEmptyGeneralNameValues = value;
            _error = null;
        }

        private void OnKindChanged(GeneralNameKind value)
        {
            _kind = value;
            ClearInputState();
        }

        private void OnValueChanged(string? value)
        {
            _value = value;
            _error = null;
        }

        private void OnOtherNameEncodingChanged(SubjectFieldEncoding value)
        {
            _otherNameEncoding = value;
            _error = null;
        }

        private void OnEdiPartyNameAssignerChanged(string? value)
        {
            _ediPartyNameAssigner = value;
            _error = null;
        }

        private void OnEdiPartyNameChanged(string? value)
        {
            _ediPartyName = value;
            _error = null;
        }

        private void OnEdiPartyNameAssignerEncodingChanged(SubjectFieldEncoding value)
        {
            _ediPartyNameAssignerEncoding = value;
            _error = null;
        }

        private void OnEdiPartyNameEncodingChanged(SubjectFieldEncoding value)
        {
            _ediPartyNameEncoding = value;
            _error = null;
        }

        private static Task<IEnumerable<OtherNameTypeCatalogItem>> SearchOtherNameTypesAsync(
            string value,
            CancellationToken cancellationToken)
        {
            IEnumerable<OtherNameTypeCatalogItem> result = OtherNameTypeCatalog.All;

            if (!string.IsNullOrWhiteSpace(value))
            {
                string searchValue = value.Trim();

                result = result.Where(item =>
                    item.DisplayName.Contains(searchValue, StringComparison.OrdinalIgnoreCase) ||
                    item.Oid.Contains(searchValue, StringComparison.OrdinalIgnoreCase) ||
                    item.Code.Contains(searchValue, StringComparison.OrdinalIgnoreCase));

                if (ObjectIdentifierUtils.IsValidOid(searchValue) &&
                    !OtherNameTypeCatalog.All.Any(item =>
                        string.Equals(item.Oid, ObjectIdentifierUtils.Normalize(searchValue), StringComparison.Ordinal)))
                {
                    result = result.Prepend(
                        OtherNameTypeCatalog.CreateCustom(
                            ObjectIdentifierUtils.Normalize(searchValue)));
                }
            }

            return Task.FromResult(result);
        }

        private static string FormatOtherNameType(OtherNameTypeCatalogItem? item)
        {
            if (item is null)
            {
                return string.Empty;
            }

            string prefix;
            if (item.IsMicrosoftSpecific)
            {
                prefix = "Microsoft";
            }
            else
            {
                if (item.IsPkixStandard)
                {
                    prefix = "PKIX";
                }
                else
                {
                    prefix = item.IsCustom
                        ? "Custom"
                        : "Other";
                }
            }

            return $"{prefix} / {item.DisplayName} ({item.Oid})";
        }

        private void OnSelectedOtherNameTypeChanged(OtherNameTypeCatalogItem? item)
        {
            _selectedOtherNameType = item;
            _otherNameTypeOid = item?.Oid;

            ApplyOtherNameDefaults(item);

            _error = null;
        }

        private void OnOtherNameTypeSearchTextChanged(string? value)
        {
            _otherNameTypeSearchText = value;
            _error = null;

            if (string.IsNullOrWhiteSpace(value))
            {
                _selectedOtherNameType = null;
                _otherNameTypeOid = null;
                return;
            }

            string normalizedValue = value.Trim();

            if (_selectedOtherNameType is not null &&
                !string.Equals(_selectedOtherNameType.Oid, normalizedValue, StringComparison.Ordinal) &&
                !string.Equals(FormatOtherNameType(_selectedOtherNameType), normalizedValue, StringComparison.Ordinal))
            {
                _selectedOtherNameType = null;

                _otherNameTypeOid = ObjectIdentifierUtils.IsValidOid(normalizedValue)
                    ? ObjectIdentifierUtils.Normalize(normalizedValue)
                    : null;
            }
        }

        private void AddName()
        {
            _error = null;

            if (AddNameDisabled)
            {
                _error = "Required value is missing.";
                return;
            }

            if (_kind == GeneralNameKind.OtherName)
            {
                string? oid = GetSelectedOtherNameTypeOid();

                if (!ObjectIdentifierUtils.IsValidOid(oid))
                {
                    _error = "OtherName type must be a valid object identifier.";
                    return;
                }
            }

            if (_kind == GeneralNameKind.RegisteredID &&
                !ObjectIdentifierUtils.IsValidOid(_value?.Trim()))
            {
                _error = "Registered ID must be a valid object identifier.";
                return;
            }

            GeneralNameEntry entry = _kind switch
            {
                GeneralNameKind.OtherName => CreateOtherNameEntry(),
                GeneralNameKind.EdiPartyName => CreateEdiPartyNameEntry(),
                _ => CreateSimpleEntry()
            };

            Model.Names.Add(entry);

            ClearInputState();
        }

        private GeneralNameEntry CreateSimpleEntry()
        {
            return new GeneralNameEntry
            {
                Kind = _kind,
                Value = _value?.Trim() ?? string.Empty
            };
        }

        private GeneralNameEntry CreateOtherNameEntry()
        {
            string typeOid = GetSelectedOtherNameTypeOid()
                ?? throw new InvalidOperationException("OtherName type OID is missing.");

            return new GeneralNameEntry
            {
                Kind = GeneralNameKind.OtherName,
                Value = _value?.Trim() ?? string.Empty,
                OtherNameTypeOid = ObjectIdentifierUtils.Normalize(typeOid),
                OtherNameEncoding = _otherNameEncoding
            };
        }

        private GeneralNameEntry CreateEdiPartyNameEntry()
        {
            return new GeneralNameEntry
            {
                Kind = GeneralNameKind.EdiPartyName,
                Value = _ediPartyName?.Trim() ?? string.Empty,
                EdiPartyNameAssigner = string.IsNullOrWhiteSpace(_ediPartyNameAssigner)
                    ? null
                    : _ediPartyNameAssigner.Trim(),
                EdiPartyName = _ediPartyName?.Trim(),
                EdiPartyNameAssignerEncoding = _ediPartyNameAssignerEncoding,
                EdiPartyNameEncoding = _ediPartyNameEncoding
            };
        }

        private void RemoveName(GeneralNameEntry name)
        {
            Model.Names.Remove(name);
        }

        private void ClearInputState()
        {
            _value = null;
            _otherNameTypeSearchText = null;
            _otherNameTypeOid = null;
            _selectedOtherNameType = null;
            _ediPartyNameAssigner = null;
            _ediPartyName = null;
            _error = null;

            _otherNameEncoding = SubjectFieldEncoding.Utf8String;
            _ediPartyNameAssignerEncoding = SubjectFieldEncoding.Utf8String;
            _ediPartyNameEncoding = SubjectFieldEncoding.Utf8String;
        }

        private string? GetSelectedOtherNameTypeOid()
        {
            if (_selectedOtherNameType is not null)
            {
                return _selectedOtherNameType.Oid;
            }

            if (ObjectIdentifierUtils.IsValidOid(_otherNameTypeOid))
            {
                return ObjectIdentifierUtils.Normalize(_otherNameTypeOid!);
            }

            if (ObjectIdentifierUtils.IsValidOid(_otherNameTypeSearchText))
            {
                return ObjectIdentifierUtils.Normalize(_otherNameTypeSearchText!);
            }

            return null;
        }

        private void ApplyOtherNameDefaults(OtherNameTypeCatalogItem? item)
        {
            if (item is null)
            {
                return;
            }

            if (item.Oid == SubjectAlternativeNameObjectIdentifiers.MicrosoftUserPrincipalName.Id ||
                item.Oid == SubjectAlternativeNameObjectIdentifiers.XmppAddress.Id ||
                item.Oid == SubjectAlternativeNameObjectIdentifiers.SmtpUtf8Mailbox.Id)
            {
                _otherNameEncoding = SubjectFieldEncoding.Utf8String;
            }
            else if (item.Oid == SubjectAlternativeNameObjectIdentifiers.DnsSrv.Id ||
                     item.Oid == SubjectAlternativeNameObjectIdentifiers.NaiRealm.Id ||
                     item.Oid == SubjectAlternativeNameObjectIdentifiers.MacAddress.Id)
            {
                _otherNameEncoding = SubjectFieldEncoding.Ia5String;
            }
            else
            {
                _otherNameEncoding = SubjectFieldEncoding.Utf8String;
            }
        }

        private Severity GetOtherNameAlertSeverity()
        {
            string? oid = GetSelectedOtherNameTypeOid();

            if (oid == SubjectAlternativeNameObjectIdentifiers.HardwareModuleName.Id ||
                oid == SubjectAlternativeNameObjectIdentifiers.PermanentIdentifier.Id)
            {
                return Severity.Warning;
            }

            return Severity.Info;
        }

        private string GetOtherNameHelpText()
        {
            string? oid = GetSelectedOtherNameTypeOid();

            if (oid == SubjectAlternativeNameObjectIdentifiers.MicrosoftUserPrincipalName.Id)
            {
                return "Microsoft UPN is encoded as otherName with OID 1.3.6.1.4.1.311.20.2.3 and usually uses UTF8String.";
            }

            if (oid == SubjectAlternativeNameObjectIdentifiers.HardwareModuleName.Id)
            {
                return "hardwareModuleName has a structured ASN.1 value. This editor currently stores a manually encoded simple value for fuzzing.";
            }

            if (oid == SubjectAlternativeNameObjectIdentifiers.PermanentIdentifier.Id)
            {
                return "permanentIdentifier has a structured ASN.1 value. This editor currently stores a manually encoded simple value for fuzzing.";
            }

            if (oid == SubjectAlternativeNameObjectIdentifiers.SmtpUtf8Mailbox.Id)
            {
                return "SmtpUTF8Mailbox can contain internationalized email addresses. UTF8String is usually the useful encoding for tests.";
            }

            return "otherName is encoded as SEQUENCE { type-id OBJECT IDENTIFIER, value [0] EXPLICIT ... }.";
        }

        private static string GetDisplayValue(GeneralNameEntry entry)
        {
            return entry.Kind switch
            {
                GeneralNameKind.EdiPartyName => entry.EdiPartyName ?? entry.Value,
                _ => entry.Value
            };
        }

        private static string GetDetails(GeneralNameEntry entry)
        {
            return entry.Kind switch
            {
                GeneralNameKind.OtherName =>
                    $"OID: {entry.OtherNameTypeOid ?? "-"}, Encoding: {entry.OtherNameEncoding}",

                GeneralNameKind.EdiPartyName =>
                    $"Name assigner: {entry.EdiPartyNameAssigner ?? "-"}, Assigner encoding: {entry.EdiPartyNameAssignerEncoding}, Party encoding: {entry.EdiPartyNameEncoding}",

                GeneralNameKind.X400Address =>
                    "DER HEX",

                GeneralNameKind.Rfc822Name or
                GeneralNameKind.DnsName or
                GeneralNameKind.UniformResourceIdentifier =>
                    "IA5String",

                GeneralNameKind.IPAddress =>
                    "OCTET STRING",

                GeneralNameKind.RegisteredID =>
                    "OBJECT IDENTIFIER",

                GeneralNameKind.DirectoryName =>
                    "X.500 Name",

                _ => "-"
            };
        }
    }
}
