namespace PkiFuzzer.Web
{
    public interface IUserDialogService
    {
        Task ShowErrorAsync(string title, string message);

        Task ShowInfoAsync(string title, string message);

        Task<bool> ConfirmAsync(string title, string message, string okText = "OK", string cancelText = "Cancel");
    }
}
