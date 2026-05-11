using Microsoft.AspNetCore.Components;
using MudBlazor;
using Org.BouncyCastle.Asn1;
using PkiFuzzer.Core.Constants.Certificates;
using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Utils;

namespace PkiFuzzer.Web.Components.Pages.HomeComponents
{
    public partial class SubjectPanel
    {
        [Parameter]
        public CertificateBuildRequest Model { get; set; } = default!;

        private SubjectFieldOption? _selectedField;
        private string? _fieldSearchText;
        private string? _fieldError;
        private bool _isValueDialogOpen;

        private bool SubjectFieldsDisabled =>
            Model.SubjectOptions.Mode != SubjectMode.Normal;

        private bool AddFieldDisabled =>
            SubjectFieldsDisabled ||
            _isValueDialogOpen ||
            (_selectedField is null && string.IsNullOrWhiteSpace(_fieldSearchText));

        private static Task<IEnumerable<SubjectFieldOption>> SearchSubjectFieldsAsync(
            string? value,
            CancellationToken cancellationToken)
        {
            IEnumerable<SubjectFieldOption> fields = SubjectFieldCatalog.PredefinedFields;

            if (string.IsNullOrWhiteSpace(value))
            {
                return Task.FromResult(fields);
            }

            string term = value.Trim();

            fields = fields.Where(field =>
                field.Code.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                field.DisplayName.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                field.Oid.Contains(term, StringComparison.OrdinalIgnoreCase));

            return Task.FromResult(fields);
        }

        private static string FormatSubjectField(SubjectFieldOption? field)
        {
            return field is null
                ? string.Empty
                : field.DisplayName;
        }

        private void OnSelectedFieldChanged(SubjectFieldOption? field)
        {
            _selectedField = field;
            _fieldError = null;

            if (field is not null)
            {
                _fieldSearchText = field.DisplayName;
            }
        }

        private void OnFieldSearchTextChanged(string? value)
        {
            _fieldSearchText = value;
            _fieldError = null;

            if (_selectedField is not null &&
                !string.Equals(_selectedField.DisplayName, value, StringComparison.Ordinal))
            {
                _selectedField = null;
            }
        }

        private async Task AddSubjectFieldAsync()
        {
            _fieldError = null;

            if (_selectedField is not null)
            {
                await OpenFieldValueDialogAsync(
                    _selectedField.DisplayName,
                    _selectedField.Oid);

                ClearFieldPicker();
                return;
            }

            if (string.IsNullOrWhiteSpace(_fieldSearchText))
            {
                _fieldError = "Select a predefined subject field or enter a custom OID.";
                return;
            }

            string customOid = _fieldSearchText.Trim();

            if (!ObjectIdentifierUtils.IsValidOid(customOid))
            {
                _fieldError = "The entered value is not a valid OID.";
                return;
            }

            SubjectFieldOption? knownField = SubjectFieldCatalog.GetByOid(customOid);

            string displayName = knownField is null
                ? $"Custom OID ({customOid})"
                : knownField.DisplayName;

            await OpenFieldValueDialogAsync(displayName, customOid);

            ClearFieldPicker();
        }

        private async Task OpenFieldValueDialogAsync(string displayName, string oid)
        {
            if (_isValueDialogOpen)
            {
                return;
            }

            _isValueDialogOpen = true;

            try
            {
                DialogParameters parameters = new()
                {
                    ["DisplayName"] = displayName,
                    ["Oid"] = oid
                };

                DialogOptions options = new()
                {
                    CloseButton = true,
                    MaxWidth = MaxWidth.Small,
                    FullWidth = true
                };

                IDialogReference dialog = await DialogService.ShowAsync<SubjectFieldValueDialog>(
                    "Subject field value",
                    parameters,
                    options);

                DialogResult? result = await dialog.Result;

                if (result is null ||
                    result.Canceled ||
                    result.Data is not SubjectFieldEntry entry)
                {
                    return;
                }

                Model.SubjectOptions.Fields.Add(entry);
            }
            finally
            {
                _isValueDialogOpen = false;
            }
        }

        private void OnSubjectModeChanged(SubjectMode mode)
        {
            Model.SubjectOptions.Mode = mode;

            if (mode != SubjectMode.Normal)
            {
                Model.SubjectOptions.Fields.Clear();
                ClearFieldPicker();
            }
        }

        private void RemoveField(SubjectFieldEntry entry)
        {
            Model.SubjectOptions.Fields.Remove(entry);
        }

        private bool IsFirstField(SubjectFieldEntry entry)
        {
            return Model.SubjectOptions.Fields.IndexOf(entry) <= 0;
        }

        private bool IsLastField(SubjectFieldEntry entry)
        {
            int index = Model.SubjectOptions.Fields.IndexOf(entry);

            return index < 0 || index == Model.SubjectOptions.Fields.Count - 1;
        }

        private void MoveFieldUp(SubjectFieldEntry entry)
        {
            int index = Model.SubjectOptions.Fields.IndexOf(entry);

            if (index <= 0)
            {
                return;
            }

            Model.SubjectOptions.Fields.RemoveAt(index);
            Model.SubjectOptions.Fields.Insert(index - 1, entry);
        }

        private void MoveFieldDown(SubjectFieldEntry entry)
        {
            int index = Model.SubjectOptions.Fields.IndexOf(entry);

            if (index < 0 || index >= Model.SubjectOptions.Fields.Count - 1)
            {
                return;
            }

            Model.SubjectOptions.Fields.RemoveAt(index);
            Model.SubjectOptions.Fields.Insert(index + 1, entry);
        }

        private void ClearFieldPicker()
        {
            _selectedField = null;
            _fieldSearchText = null;
            _fieldError = null;
        }

        private static string GetEncodingLabel(SubjectFieldEncoding encoding)
        {
            return encoding switch
            {
                SubjectFieldEncoding.Default => "Default",
                SubjectFieldEncoding.Utf8String => "UTF8String",
                SubjectFieldEncoding.PrintableString => "PrintableString",
                SubjectFieldEncoding.Ia5String => "IA5String",
                SubjectFieldEncoding.BmpString => "BMPString",
                SubjectFieldEncoding.TeletexString => "TeletexString",
                SubjectFieldEncoding.UniversalString => "UniversalString",
                _ => "Default"
            };
        }

        private static string GetMultipleValueModeLabel(SubjectMultipleValueMode mode)
        {
            return mode switch
            {
                SubjectMultipleValueMode.MultipleFieldInstances =>
                    "Multiple instances of the same field",

                SubjectMultipleValueMode.MultiValuedField =>
                    "Single field with multiple values",

                _ => "-"
            };
        }

        private async Task EditFieldAsync(SubjectFieldEntry entry)
        {
            if (_isValueDialogOpen)
            {
                return;
            }

            int index = Model.SubjectOptions.Fields.IndexOf(entry);

            if (index < 0)
            {
                return;
            }

            _isValueDialogOpen = true;

            try
            {
                DialogParameters parameters = new()
                {
                    ["DisplayName"] = entry.DisplayName,
                    ["Oid"] = entry.Oid,
                    ["InitialEntry"] = CloneEntry(entry)
                };

                DialogOptions options = new()
                {
                    CloseButton = true,
                    MaxWidth = MaxWidth.Small,
                    FullWidth = true
                };

                IDialogReference dialog = await DialogService.ShowAsync<SubjectFieldValueDialog>(
                    "Edit subject field",
                    parameters,
                    options);

                DialogResult? result = await dialog.Result;

                if (result is null ||
                    result.Canceled ||
                    result.Data is not SubjectFieldEntry updatedEntry)
                {
                    return;
                }

                Model.SubjectOptions.Fields[index] = updatedEntry;
            }
            finally
            {
                _isValueDialogOpen = false;
            }
        }

        private static SubjectFieldEntry CloneEntry(SubjectFieldEntry entry)
        {
            return new SubjectFieldEntry
            {
                DisplayName = entry.DisplayName,
                Oid = entry.Oid,
                Encoding = entry.Encoding,
                MultipleValueMode = entry.MultipleValueMode,
                Values = [.. entry.Values]
            };
        }
    }
}
