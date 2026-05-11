using Org.BouncyCastle.Asn1;

namespace PkiFuzzer.Core.Models.KeyTypes.Ec
{
    public sealed class EcCurveOption
    {
        public required string Code { get; init; }

        public required string DisplayName { get; init; }

        public required DerObjectIdentifier CurveOid { get; init; }

        public required int KeySizeBits { get; init; }

        public required string Family { get; init; }
    }
}
