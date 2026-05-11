using System.Text.Json.Serialization;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class CustomAsn1Node
    {
        public string Type { get; set; } = "Sequence";

        public string? Value { get; set; }

        public int? TagNo { get; set; }

        public bool Explicit { get; set; } = true;

        public List<CustomAsn1Node> Children { get; set; } = [];

        [JsonIgnore]
        public bool HasChildren => Children.Count > 0;
    }
}