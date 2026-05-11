namespace PkiFuzzer.Core.Models.SignatureAlgorithmPolicies
{
    public static class RsaSignatureAlgorithmPolicy
    {
        public static IReadOnlyList<SignatureAlgorithmOption> SafeAlgorithms { get; } =
        [
            new() { Code = "SHA256withRSA", DisplayName = "SHA-256 with RSA" },
            new() { Code = "SHA384withRSA", DisplayName = "SHA-384 with RSA" },
            new() { Code = "SHA512withRSA", DisplayName = "SHA-512 with RSA" },

            new() { Code = "SHA256withRSAandMGF1", DisplayName = "SHA-256 with RSA-PSS" },
            new() { Code = "SHA384withRSAandMGF1", DisplayName = "SHA-384 with RSA-PSS" },
            new() { Code = "SHA512withRSAandMGF1", DisplayName = "SHA-512 with RSA-PSS" }
        ];

        public static IReadOnlyList<SignatureAlgorithmOption> LegacyAlgorithms { get; } =
        [
            new() { Code = "SHA1withRSA", DisplayName = "SHA-1 with RSA", IsLegacy = true },
            new() { Code = "SHA1withRSAandMGF1", DisplayName = "SHA-1 with RSA-PSS", IsLegacy = true },

            new() { Code = "MD5withRSA", DisplayName = "MD5 with RSA", IsLegacy = true, AllowedForCsr = false, AllowedForCertificate = false },
            new() { Code = "MD2withRSA", DisplayName = "MD2 with RSA", IsLegacy = true, AllowedForCsr = false, AllowedForCertificate = false }
        ];

        public static IReadOnlyList<SignatureAlgorithmOption> GetAll(bool includeLegacy)
        {
            return includeLegacy
                ? [.. SafeAlgorithms, .. LegacyAlgorithms]
                : SafeAlgorithms;
        }
    }
}
