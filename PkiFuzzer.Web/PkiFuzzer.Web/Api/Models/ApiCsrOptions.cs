namespace PkiFuzzer.Web.Api.Models
{
    public sealed class ApiCsrOptions
    {
        public bool? GenerateCsr { get; set; }

        public bool? IncludeExtensionsInCsr { get; set; }
    }
}
