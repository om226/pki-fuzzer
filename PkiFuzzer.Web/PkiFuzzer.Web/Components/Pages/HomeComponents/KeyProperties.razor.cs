using Microsoft.AspNetCore.Components;
using PkiFuzzer.Core.Interfaces.KeyGeneration;
using PkiFuzzer.Core.Models;
using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Models.KeyTypes;
using PkiFuzzer.Core.Models.KeyTypes.Rsa;

namespace PkiFuzzer.Web.Components.Pages.HomeComponents
{
    public partial class KeyProperties
    {
        [Parameter]
        public EventCallback SelectedKeyTypeChanged { get; set; }

        [Inject]
        private ISupportedKeyRegistry KeyRegistry { get; set; } = default!;

        [Parameter]
        public CertificateBuildRequest Model { get; set; } = default!;

        private List<KeyTypeBase> _supportedKeyTypes = [];

        protected override void OnInitialized()
        {
            _supportedKeyTypes = KeyRegistry.GetSupportedKeys();

            if (_supportedKeyTypes.Count == 0)
            {
                throw new InvalidOperationException("No key types are registered.");
            }

            if (Model.KeyType is null)
            {
                KeyTypeBase defaultKeyType =
                    _supportedKeyTypes.FirstOrDefault(x => x is RsaKeyType)
                    ?? _supportedKeyTypes[0];

                _ = ApplyKeyTypeAsync(defaultKeyType);

                return;
            }

            if (Model.KeyGenSpec is null || !string.Equals(Model.KeyType.Code, Model.KeyGenSpec.KeyTypeCode, StringComparison.Ordinal))
            {
                Model.KeyGenSpec = Model.KeyType.CreateDefaultKeyGenSpec();
            }

            EnsureSignatureAlgorithm();
        }

        private void OnKeyTypeChanged(KeyTypeBase keyType)
        {
            _ = ApplyKeyTypeAsync(keyType);
        }

        private async Task ApplyKeyTypeAsync(KeyTypeBase keyType)
        {
            Model.KeyType = keyType;
            Model.KeyGenSpec = keyType.CreateDefaultKeyGenSpec();
            Model.GenerateCsr = keyType.SupportsCsrGeneration;
            Model.GenerateCertificate = keyType.SupportsCertificateGeneration;

            await SelectedKeyTypeChanged.InvokeAsync();

            EnsureSignatureAlgorithm();
        }

        private void EnsureSignatureAlgorithm()
        {
            IReadOnlyList<SignatureAlgorithmOption> algorithms = Model.KeyType.GetSupportedSignatureAlgorithms(Model.KeyGenSpec);

            if (!Model.KeyType.SupportsSigning || algorithms.Count == 0)
            {
                Model.CsrSignatureAlgorithm = null;
                return;
            }

            if (Model.CsrSignatureAlgorithm is null ||
                algorithms.All(x => !string.Equals(x.Code, Model.CsrSignatureAlgorithm.Code, StringComparison.Ordinal)))
            {
                Model.CsrSignatureAlgorithm = algorithms[0];
            }
        }
    }
}
