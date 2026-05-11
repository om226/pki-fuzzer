using Microsoft.AspNetCore.Components;
using PkiFuzzer.Core.Constants.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;
using PkiFuzzer.Core.Utils;

namespace PkiFuzzer.Web.Components.CertificateGenerator.Extensions.Editors
{
    public partial class SubjectDirectoryAttributesExtensionEditor
    {
        [Parameter]
        public SubjectDirectoryAttributesExtensionOptions Model { get; set; } = default!;

        private string? _attributeOid;
        private string? _displayName;
        private string? _prefix;
        private string? _content;
        private string? _error;

        private SubjectDirectoryAttributeValueEncoding _encoding =
            SubjectDirectoryAttributeValueEncoding.Utf8String;

        private bool _usePrefixAndContentFormat = true;

        private bool AddAttributeDisabled =>
            (!Model.AllowEmptyAttributeOid && string.IsNullOrWhiteSpace(_attributeOid)) ||
            (!Model.AllowEmptyAttributeValue && string.IsNullOrWhiteSpace(_content));

        private void OnOug140OidBaseChanged(string value)
        {
            Model.Oug140OidBase = value;
            _error = null;
        }

        private void OnAttributeOidChanged(string? value)
        {
            _attributeOid = value;
            _error = null;
        }

        private void OnDisplayNameChanged(string? value)
        {
            _displayName = value;
            _error = null;
        }

        private void OnPrefixChanged(string? value)
        {
            _prefix = value;
            _error = null;
        }

        private void OnContentChanged(string? value)
        {
            _content = value;
            _error = null;
        }

        private void OnEncodingChanged(SubjectDirectoryAttributeValueEncoding value)
        {
            _encoding = value;
            _error = null;
        }

        private void OnUsePrefixAndContentFormatChanged(bool value)
        {
            _usePrefixAndContentFormat = value;
            _error = null;
        }

        private void OnUseMalformedAttributeTypeEncodingChanged(bool value)
        {
            Model.UseMalformedAttributeTypeEncoding = value;
            _error = null;
        }

        private void AddAttribute()
        {
            _error = null;

            string oid = _attributeOid?.Trim() ?? string.Empty;
            string prefix = _prefix?.Trim() ?? string.Empty;
            string content = _content?.Trim() ?? string.Empty;

            if (!ValidateAttributeOid(oid))
            {
                return;
            }

            if (!ValidateAttributeContent(content))
            {
                return;
            }

            SubjectDirectoryAttributeEntry entry = new()
            {
                AttributeOid = oid,
                DisplayName = _displayName?.Trim(),
                Prefix = prefix,
                Content = content,
                Encoding = _encoding,
                UsePrefixAndContentFormat = _usePrefixAndContentFormat
            };

            if (!ValidateEffectiveValue(entry))
            {
                return;
            }

            if (!ValidateDuplicateOid(oid))
            {
                return;
            }

            Model.Attributes.Add(entry);
            ClearInput();
        }

        private bool ValidateAttributeOid(string oid)
        {
            if (!Model.AllowEmptyAttributeOid &&
                string.IsNullOrWhiteSpace(oid))
            {
                _error = "Attribute OID is required.";
                return false;
            }

            if (!Model.UseMalformedAttributeTypeEncoding &&
                !string.IsNullOrWhiteSpace(oid) &&
                !ObjectIdentifierUtils.IsValidOid(oid))
            {
                _error = "Attribute OID must be a valid object identifier.";
                return false;
            }

            return true;
        }

        private bool ValidateAttributeContent(string content)
        {
            if (!Model.AllowEmptyAttributeValue &&
                string.IsNullOrWhiteSpace(content))
            {
                _error = "Attribute content is required.";
                return false;
            }

            return true;
        }

        private bool ValidateEffectiveValue(SubjectDirectoryAttributeEntry entry)
        {
            if (Model.EnforceOug140Max64Characters &&
                entry.EffectiveValue.Length > 64)
            {
                _error = "OUG 140 value must not exceed 64 characters including prefix.";
                return false;
            }

            return true;
        }

        private bool ValidateDuplicateOid(string oid)
        {
            if (Model.AllowDuplicateAttributeOids)
            {
                return true;
            }

            bool exists = Model.Attributes.Any(attribute =>
                string.Equals(
                    attribute.AttributeOid?.Trim(),
                    oid,
                    StringComparison.OrdinalIgnoreCase));

            if (exists)
            {
                _error = "Duplicate attribute OIDs are not allowed.";
                return false;
            }

            return true;
        }

        private void LoadOug140ArchitectSample()
        {
            _error = null;

            if (!ValidateOug140OidBase())
            {
                return;
            }

            Model.Attributes = Oug140SubjectDirectoryAttributeFactory
                .CreateArchitectWithSigningRightSample(Model.Oug140OidBase);

            Model.AllowDuplicateAttributeOids = true;
            Model.EnforceOug140Max64Characters = true;
            Model.UseMalformedAttributeTypeEncoding = false;
        }

        private void LoadOug140MultipleRightsSample()
        {
            _error = null;

            if (!ValidateOug140OidBase())
            {
                return;
            }

            Model.Attributes = Oug140SubjectDirectoryAttributeFactory
                .CreateMultipleArchitectRightsSample(Model.Oug140OidBase);

            Model.AllowDuplicateAttributeOids = true;
            Model.EnforceOug140Max64Characters = true;
            Model.UseMalformedAttributeTypeEncoding = false;
        }

        private bool ValidateOug140OidBase()
        {
            string oidBase = Model.Oug140OidBase?.Trim().TrimEnd('.') ?? string.Empty;

            if (string.IsNullOrWhiteSpace(oidBase))
            {
                _error = "OUG 140 OID base is required.";
                return false;
            }

            if (!ObjectIdentifierUtils.IsValidOid(oidBase))
            {
                _error = "OUG 140 OID base must be a valid object identifier.";
                return false;
            }

            Model.Oug140OidBase = oidBase;
            return true;
        }

        private void RemoveAttribute(SubjectDirectoryAttributeEntry entry)
        {
            Model.Attributes.Remove(entry);
        }

        private void ClearInput()
        {
            _attributeOid = null;
            _displayName = null;
            _prefix = null;
            _content = null;
            _encoding = SubjectDirectoryAttributeValueEncoding.Utf8String;
            _usePrefixAndContentFormat = true;
            _error = null;
        }
    }
}
