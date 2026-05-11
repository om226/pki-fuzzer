namespace PkiFuzzer.Web.Api.Models
{
    public sealed class ApiSerialNumberOptions
    {
        public string? Mode { get; set; }

        public int? RandomLengthBytes { get; set; }

        public bool? AllowHighBitSet { get; set; }

        public string? CustomHexValue { get; set; }

        public string? CustomDecimalValue { get; set; }
    }
}
