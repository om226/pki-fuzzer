using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.X509;
using PkiFuzzer.Core.Interfaces.Issuers;
using PkiFuzzer.Core.Models.Issuers;
using PkiFuzzer.Core.Models.KeyGeneration;
using PkiFuzzer.Core.Models.KeyTypes.Rsa;
using PkiFuzzer.Core.Models.KeyTypes.Ec;
using PkiFuzzer.Core.Models.KeyTypes;

namespace PkiFuzzer.Core.Generators.Issuers
{
    public class UploadedCaPkcs12Inspector(IUploadedCaPkcs12Loader uploadedCaPkcs12Loader) : IUploadedCaPkcs12Inspector
    {
        public UploadedCaPkcs12InspectionResult Inspect(byte[] content, string? password)
        {
            IssuerMaterial issuerMaterial = uploadedCaPkcs12Loader.Load(content, password);

            (KeyTypeBase keyType, KeyGenSpecBase keyGenSpec) = ResolveKeyType(issuerMaterial.Certificate);

            return new UploadedCaPkcs12InspectionResult
            {
                KeyType = keyType,
                Subject = issuerMaterial.Certificate.SubjectDN.ToString(),
                SupportedSignatureAlgorithms = keyType.GetSupportedSignatureAlgorithms(keyGenSpec)
            };
        }

        private static (KeyTypeBase, KeyGenSpecBase) ResolveKeyType(X509Certificate certificate)
        {
            AsymmetricKeyParameter publicKey = certificate.GetPublicKey();

            return publicKey switch
            {
                RsaKeyParameters => ConstructRSAParameters(publicKey),
                ECKeyParameters => ConstructECParameters(publicKey),
                _ => throw new NotSupportedException(
                    $"Issuer public key type '{certificate.GetPublicKey().GetType().Name}' is not supported yet.")
            };
        }

        private static (KeyTypeBase, KeyGenSpecBase) ConstructECParameters(AsymmetricKeyParameter publicKey)
        {
            ECKeyParameters ecPublicKey = (ECKeyParameters)publicKey;

            DerObjectIdentifier? curveOid = ecPublicKey.PublicKeyParamSet ?? throw new NotSupportedException(
                    "EC issuer certificate does not use a named curve OID.");

            EcCurveOption? curve = EcCurveCatalog.ExtendedPkixCurves.FirstOrDefault(c => c.CurveOid.Equals(curveOid));

            return curve is null
                ? throw new NotSupportedException(
                    $"EC named curve '{curveOid.Id}' is not supported yet.")
                : (
                new EcKeyType
                {
                    IncludeBrainpoolCurves = true,
                    IncludeExtendedSha2Algorithms = true
                },
                new EcKeyGenSpec
                {
                    NamedCurve = curve.Code
                });
        }

        private static (KeyTypeBase, KeyGenSpecBase) ConstructRSAParameters(AsymmetricKeyParameter publicKey)
        {
            RsaKeyParameters rsaPublicKey = (RsaKeyParameters)publicKey;

            return (new RsaKeyType(), new RsaKeyGenSpec() { KeySize = rsaPublicKey.Modulus.BitLength }); 
        }
    }
}
