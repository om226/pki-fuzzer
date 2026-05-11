namespace PkiFuzzer.Core.Models.KeyTypes.MlKem
{
    public class MlKemParameterSetOption
    {
        public required string Code { get; init; }

        public required int NistSecurityCategory { get; init; }

        public string? Description { get; init; }
    }
}
