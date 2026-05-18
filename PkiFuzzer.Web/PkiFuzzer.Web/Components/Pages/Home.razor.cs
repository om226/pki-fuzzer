using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Forms;
using Microsoft.JSInterop;
using MudBlazor;
using PkiFuzzer.Core.Interfaces.Archives;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Interfaces.Export;
using PkiFuzzer.Core.Interfaces.Issuers;
using PkiFuzzer.Core.Interfaces.KeyGeneration;
using PkiFuzzer.Core.Models;
using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Models.Export;
using PkiFuzzer.Core.Models.Issuers;
using PkiFuzzer.Core.Models.KeyGeneration;

namespace PkiFuzzer.Web.Components.Pages
{
    public partial class Home
    {
        [Inject]
        private IArtifactArchiveBuilder ArtifactArchiveBuilder { get; set; } = default!;

        [Inject]
        private ISupportedKeyRegistry KeyRegistry { get; set; } = default!;

        [Inject]
        private IArtifactsGenerator ArtifactsGenerator { get; set; } = default!;

        [Inject]
        private IX509SubjectGenerator X509SubjectGenerator { get; set; } = default!;

        [Inject]
        private IJSRuntime JS { get; set; } = default!;

        [Inject]
        private IUploadedCaPkcs12Inspector UploadedCaPkcs12Inspector { get; set; } = default!;

        [Inject]
        private IUserDialogService UserDialogService { get; set; } = default!;

        [Inject]
        private IDialogService DialogService { get; set; } = default!;

        private readonly CertificateBuildRequest _model = new();

        private bool _isBusy;
        private IReadOnlyCollection<SignatureAlgorithmOption> _availableCertificateSignatureAlgorithms = [];
        private string? _uploadedCaIssuerSubject;
        private string? _uploadedCaInspectionError;

        private bool IsMlKemSelected => _model.KeyGenSpec is MlKemKeyGenSpec;

        private bool CanGenerateCsr => _model.KeyType?.SupportsCsrGeneration == true;

        private Task HandleProfileApplied()
        {
            ResetUploadedCaSelection();
            NormalizeOutputModeForSelectedKeyType();
            StateHasChanged();

            return Task.CompletedTask;
        }

        protected override void OnInitialized()
        {
            _model.Subject = X509SubjectGenerator.CreateEmptySubject();
            NormalizeOutputModeForSelectedKeyType();
        }

        private async Task HandleGenerate()
        {
            if (_isBusy)
            {
                return;
            }

            NormalizeOutputModeForSelectedKeyType();

            ValidateValidityPeriod();

            _isBusy = true;
            StateHasChanged();

            try
            {
                await Task.Yield();

                GeneratedArchiveResult archive = await Task.Run(() =>
                {
                    GeneratedArtifactBundle bundle = ArtifactsGenerator.Generate(_model);
                    return ArtifactArchiveBuilder.Build(bundle);
                });

                await using MemoryStream stream = new(archive.Content);
                using DotNetStreamReference streamReference = new(stream);

                await JS.InvokeVoidAsync(
                    "downloadFileFromStream",
                    archive.FileName,
                    archive.ContentType,
                    streamReference);
            }
            catch (Exception ex)
            {
                _isBusy = false;
                StateHasChanged();

                await UserDialogService.ShowErrorAsync("Error generating artifacts", ex.Message);
            }
            finally
            {
                _isBusy = false;
                StateHasChanged();
            }
        }

        private void ValidateValidityPeriod()
        {
            if (_model.Validity.EndDate <= _model.Validity.StartDate)
            {
                throw new InvalidOperationException("End date must be after start date.");
            }
        }

        private string GenerateButtonText => _model.OutputMode switch
        {
            CertificateOutputMode.CsrOnly => "Generate CSR",
            CertificateOutputMode.SelfSignedCertificate => "Generate Self-Signed Certificate",
            CertificateOutputMode.CaSignedCertificate => "Generate Certificate",
            _ => "Generate"
        };

        private Task HandleKeyTypeChanged()
        {
            NormalizeOutputModeForSelectedKeyType();
            StateHasChanged();

            return Task.CompletedTask;
        }

        private bool IsOutputModeDisabled(CertificateOutputMode outputMode)
        {
            if (!IsMlKemSelected)
            {
                return false;
            }

            return outputMode is CertificateOutputMode.CsrOnly
                or CertificateOutputMode.SelfSignedCertificate;
        }

        private void OnOutputModeChanged(CertificateOutputMode outputMode)
        {
            if (IsMlKemSelected &&
                outputMode is CertificateOutputMode.CsrOnly or CertificateOutputMode.SelfSignedCertificate)
            {
                _model.OutputMode = CertificateOutputMode.CaSignedCertificate;
                _model.CsrSignatureAlgorithm = null;

                ResetUploadedCaSelection();

                return;
            }

            _model.OutputMode = outputMode;

            NormalizeOutputModeForSelectedKeyType();
            ResetUploadedCaSelection();
        }

        private void NormalizeOutputModeForSelectedKeyType()
        {
            if (!IsMlKemSelected)
            {
                return;
            }

            if (_model.OutputMode is CertificateOutputMode.CsrOnly
                or CertificateOutputMode.SelfSignedCertificate)
            {
                _model.OutputMode = CertificateOutputMode.CaSignedCertificate;
            }

            _model.CsrSignatureAlgorithm = null;
        }

        private async Task HandleCaPkcs12PasswordChanged(string? value)
        {
            _model.CaSigning.UploadedCaPkcs12Password = value;
            await TryInspectUploadedCaPkcs12Async();
        }

        private async Task HandleCaPkcs12Selected(InputFileChangeEventArgs e)
        {
            IBrowserFile file = e.File;

            await using Stream stream = file.OpenReadStream(maxAllowedSize: 10 * 1024 * 1024);
            using MemoryStream memoryStream = new();

            await stream.CopyToAsync(memoryStream);

            _model.CaSigning.UploadedCaPkcs12FileName = file.Name;
            _model.CaSigning.UploadedCaPkcs12Content = memoryStream.ToArray();

            await TryInspectUploadedCaPkcs12Async();
        }

        private async Task TryInspectUploadedCaPkcs12Async()
        {
            _uploadedCaInspectionError = null;

            if (_isBusy)
            {
                return;
            }

            _isBusy = true;
            StateHasChanged();

            try
            {
                ResetUploadedCaInspectionState();

                if (!CanInspectUploadedCaPkcs12())
                {
                    return;
                }

                try
                {
                    UploadedCaPkcs12InspectionResult inspectionResult =
                        UploadedCaPkcs12Inspector.Inspect(
                            _model.CaSigning.UploadedCaPkcs12Content!,
                            _model.CaSigning.UploadedCaPkcs12Password);

                    ApplyInspectionResult(inspectionResult);
                }
                catch (Exception ex)
                {
                    _uploadedCaInspectionError = ex.Message;
                }
            }
            finally
            {
                _isBusy = false;
                StateHasChanged();
            }
        }

        private bool CanInspectUploadedCaPkcs12()
        {
            return _model.CaSigning.UploadedCaPkcs12Content is { Length: > 0 }
                   && !string.IsNullOrEmpty(_model.CaSigning.UploadedCaPkcs12Password);
        }

        private void ResetUploadedCaSelection()
        {
            ResetUploadedCaInspectionState();

            _model.CaSigning.UploadedCaPkcs12Content = null;
            _model.CaSigning.UploadedCaPkcs12Password = null;
            _model.CaSigning.UploadedCaPkcs12FileName = null;
            _uploadedCaInspectionError = null;
        }

        private void ResetUploadedCaInspectionState()
        {
            _availableCertificateSignatureAlgorithms = [];
            _uploadedCaIssuerSubject = null;
            _model.CaSigning.IssuerKeyType = null;
            _model.CertificateSignatureAlgorithm = null;
        }

        private void ApplyInspectionResult(UploadedCaPkcs12InspectionResult inspectionResult)
        {
            _model.CaSigning.IssuerKeyType = inspectionResult.KeyType;
            _availableCertificateSignatureAlgorithms = inspectionResult.SupportedSignatureAlgorithms;
            _uploadedCaIssuerSubject = inspectionResult.Subject;
            _model.CertificateSignatureAlgorithm =
                _availableCertificateSignatureAlgorithms.FirstOrDefault();
        }

        private async Task ShowHelpManualAsync()
        {
            DialogOptions options = new()
            {
                CloseOnEscapeKey = true,
                MaxWidth = MaxWidth.Large,
                FullWidth = true,
                BackdropClick = true
            };

            await DialogService.ShowAsync<HelpManualDialog>(
                "PkiFuzzer help manual",
                [],
                options);
        }
    }
}