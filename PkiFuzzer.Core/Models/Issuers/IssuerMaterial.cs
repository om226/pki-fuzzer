using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;

namespace PkiFuzzer.Core.Models.Issuers
{
    public sealed class IssuerMaterial
    {
        public required X509Certificate Certificate { get; init; }

        public required AsymmetricCipherKeyPair KeyPair { get; init; }
    }
}
