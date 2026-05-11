using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.TeleTrust;
using PkiFuzzer.Core.Constants.Crypto;

namespace PkiFuzzer.Core.Models.KeyTypes.Ec
{
    public static class EcCurveCatalog
    {
        private const string _nistFamily = "NIST";
        private const string _brainpoolFamily = "Brainpool";

        public static EcCurveOption Secp256r1 { get; } = new()
        {
            Code = EcCurveCodes.Secp256r1,
            DisplayName = "NIST P-256 (secp256r1)",
            CurveOid = SecObjectIdentifiers.SecP256r1,
            KeySizeBits = 256,
            Family = _nistFamily
        };

        public static EcCurveOption Secp384r1 { get; } = new()
        {
            Code = EcCurveCodes.Secp384r1,
            DisplayName = "NIST P-384 (secp384r1)",
            CurveOid = SecObjectIdentifiers.SecP384r1,
            KeySizeBits = 384,
            Family = _nistFamily
        };

        public static EcCurveOption Secp521r1 { get; } = new()
        {
            Code = EcCurveCodes.Secp521r1,
            DisplayName = "NIST P-521 (secp521r1)",
            CurveOid = SecObjectIdentifiers.SecP521r1,
            KeySizeBits = 521,
            Family = _nistFamily
        };

        public static EcCurveOption BrainpoolP256r1 { get; } = new()
        {
            Code = EcCurveCodes.BrainpoolP256r1,
            DisplayName = "Brainpool P256r1",
            CurveOid = TeleTrusTObjectIdentifiers.BrainpoolP256R1,
            KeySizeBits = 256,
            Family = _brainpoolFamily
        };

        public static EcCurveOption BrainpoolP384r1 { get; } = new()
        {
            Code = EcCurveCodes.BrainpoolP384r1,
            DisplayName = "Brainpool P384r1",
            CurveOid = TeleTrusTObjectIdentifiers.BrainpoolP384R1,
            KeySizeBits = 384,
            Family = _brainpoolFamily
        };

        public static EcCurveOption BrainpoolP512r1 { get; } = new()
        {
            Code = EcCurveCodes.BrainpoolP512r1,
            DisplayName = "Brainpool P512r1",
            CurveOid = TeleTrusTObjectIdentifiers.BrainpoolP512R1,
            KeySizeBits = 512,
            Family = _brainpoolFamily
        };

        public static IReadOnlyList<EcCurveOption> DefaultPkixCurves { get; } =
        [
            Secp256r1,
            Secp384r1,
            Secp521r1
        ];

        public static IReadOnlyList<EcCurveOption> ExtendedPkixCurves { get; } =
        [
            .. DefaultPkixCurves,
            BrainpoolP256r1,
            BrainpoolP384r1,
            BrainpoolP512r1
        ];

        public static IReadOnlyList<EcCurveOption> GetSupportedCurves(bool includeBrainpoolCurves)
        {
            return includeBrainpoolCurves
                ? ExtendedPkixCurves
                : DefaultPkixCurves;
        }

        public static EcCurveOption GetByCode(string code)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(code);

            EcCurveOption? curve = ExtendedPkixCurves.FirstOrDefault(c =>
                string.Equals(c.Code, code, StringComparison.OrdinalIgnoreCase));

            return curve ?? throw new ArgumentOutOfRangeException(
                nameof(code),
                code,
                $"Unsupported EC named curve '{code}'.");
        }
    }
}
