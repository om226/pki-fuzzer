namespace PkiFuzzer.Web.Api.Models
{
    public sealed class ApiErrorResponse
    {
        public string Error { get; set; } = string.Empty;

        public string? Details { get; set; }
    }
}
