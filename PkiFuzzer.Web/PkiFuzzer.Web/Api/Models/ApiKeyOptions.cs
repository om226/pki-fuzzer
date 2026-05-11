namespace PkiFuzzer.Web.Api.Models
{
    public sealed class ApiKeyOptions
    {
        public string? KeyType { get; set; }

        public int? RsaKeySize { get; set; }

        public string? EcNamedCurve { get; set; }

        public string? EcParameterEncoding { get; set; }

        public string? MlDsaParameterSet { get; set; }

        public string? MlKemParameterSet { get; set; }

        public string? SlhDsaParameterSet { get; set; }
    }
}
