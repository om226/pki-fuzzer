namespace PkiFuzzer.Core.Models.KeyTypes.SlhDsa
{
    public sealed class SlhDsaParameterSetOption
    {
        public required string Code { get; init; }

        public required int NistSecurityCategory { get; init; }

        public required string HashFamily { get; init; }

        public required string Variant { get; init; }

        public string? Description { get; init; }
    }
}
