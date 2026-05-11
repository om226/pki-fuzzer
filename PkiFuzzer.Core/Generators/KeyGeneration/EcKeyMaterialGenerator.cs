using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using PkiFuzzer.Core.Interfaces.KeyGeneration;
using PkiFuzzer.Core.Models.KeyGeneration;
using PkiFuzzer.Core.Models.KeyTypes.Ec;

namespace PkiFuzzer.Core.Generators.KeyMaterialGenerators
{
    public sealed class EcKeyMaterialGenerator : IEcKeyMaterialGenerator
    {
        public AsymmetricCipherKeyPair Generate(EcKeyGenSpec spec)
        {
            ArgumentNullException.ThrowIfNull(spec);

            if (string.IsNullOrWhiteSpace(spec.NamedCurve))
                throw new ArgumentException("Curve name must be provided.", nameof(spec));

            return spec.ParameterEncoding == EcParameterEncoding.NamedCurve
                ? GenerateWithNamedCurve(spec.NamedCurve)
                : GenerateWithExplicitParameters(spec.NamedCurve);
        }

        private static AsymmetricCipherKeyPair GenerateWithNamedCurve(string curveName)
        {
            DerObjectIdentifier oid = ResolveCurveOid(curveName);
            ECKeyPairGenerator keygen = new();
            keygen.Init(new ECKeyGenerationParameters(oid, new SecureRandom()));
            return keygen.GenerateKeyPair();
        }

        private static AsymmetricCipherKeyPair GenerateWithExplicitParameters(string curveName)
        {
            ECDomainParameters domainParams = ResolveDomainParameters(curveName);
            ECKeyPairGenerator keygen = new();
            keygen.Init(new ECKeyGenerationParameters(domainParams, new SecureRandom()));
            return keygen.GenerateKeyPair();
        }

        private static DerObjectIdentifier ResolveCurveOid(string curveName) =>
            SecNamedCurves.GetOid(curveName)
            ?? ECNamedCurveTable.GetOid(curveName)
            ?? throw new InvalidOperationException($"Unsupported EC curve '{curveName}'.");

        private static ECDomainParameters ResolveDomainParameters(string curveName)
        {
            X9ECParameters curve = SecNamedCurves.GetByName(curveName)
                                   ?? ECNamedCurveTable.GetByName(curveName)
                                   ?? throw new InvalidOperationException($"Unsupported EC curve '{curveName}'.");

            return new ECDomainParameters(
                curve.Curve,
                curve.G,
                curve.N,
                curve.H,
                curve.GetSeed());
        }
    }
}
