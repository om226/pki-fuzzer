namespace PkiFuzzer.Core.Models.KeyTypes.MlDsa
{
    public sealed class MlDsaParameterSetOption
    {
        public required string Code { get; init; }


        public required int NistSecurityCategory { get; init; }

        public string? Description { get; init; }
    }
}
