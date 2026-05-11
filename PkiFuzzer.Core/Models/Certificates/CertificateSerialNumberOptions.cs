namespace PkiFuzzer.Core.Models.Certificates
{
    public sealed class CertificateSerialNumberOptions
    {
        public CertificateSerialNumberMode Mode { get; set; } =
            CertificateSerialNumberMode.Random;

        /// <summary>
        /// Random serial length in bytes.
        /// </summary>
        public int RandomLengthBytes { get; set; } = 16;

        /// <summary>
        /// If true, the most significant bit may be set and DER encoding may need a leading 00 byte.
        /// If false, the generated serial is forced positive without setting the sign bit.
        /// </summary>
        public bool AllowHighBitSet { get; set; }

        /// <summary>
        /// HEX value, separators allowed.
        /// </summary>
        public string? CustomHexValue { get; set; }

        /// <summary>
        /// Decimal integer value.
        /// </summary>
        public string? CustomDecimalValue { get; set; }
    }
}
