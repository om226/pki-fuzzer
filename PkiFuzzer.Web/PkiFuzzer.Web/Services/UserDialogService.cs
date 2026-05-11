using MudBlazor;
using PkiFuzzer.Web.Components;

namespace PkiFuzzer.Web.Services
{
    public sealed class UserDialogService(IDialogService dialogService) : IUserDialogService
    {
        public async Task ShowErrorAsync(string title, string message)
        {
            DialogParameters<ErrorDialog> parameters = new()
            {
                { x => x.Title, title },
                { x => x.Message, message }
            };

            DialogOptions options = new()
            {
                CloseOnEscapeKey = true,
                MaxWidth = MaxWidth.Small,
                FullWidth = true,
                BackdropClick = false
            };

            await dialogService.ShowAsync<ErrorDialog>(title, parameters, options);
        }

        public Task ShowInfoAsync(string title, string message)
        {
            return dialogService.ShowMessageBoxAsync(
                title: title,
                message: message,
                yesText: "OK",
                noText: null,
                cancelText: null,
                options: BuildDefaultOptions());
        }

        public async Task<bool> ConfirmAsync(string title, string message, string okText = "OK", string cancelText = "Cancel")
        {
            bool? result = await dialogService.ShowMessageBoxAsync(
                title: title,
                message: message,
                yesText: okText,
                noText: null,
                cancelText: cancelText,
                options: BuildDefaultOptions());

            return result == true;
        }

        private static DialogOptions BuildDefaultOptions() => new()
        {
            CloseOnEscapeKey = true,
            MaxWidth = MaxWidth.Small,
            FullWidth = true
        };
    }
}
