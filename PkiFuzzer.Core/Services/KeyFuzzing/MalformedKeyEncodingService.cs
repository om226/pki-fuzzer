using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using PkiFuzzer.Core.Interfaces.KeyFuzzing;
using PkiFuzzer.Core.Models.KeyFuzzing;
using PkiFuzzer.Core.Models.KeyTypes;
using PkiFuzzer.Core.Models.KeyTypes.Ec;
using PkiFuzzer.Core.Models.KeyTypes.MlDsa;
using PkiFuzzer.Core.Models.KeyTypes.MlKem;
using PkiFuzzer.Core.Models.KeyTypes.Rsa;
using PkiFuzzer.Core.Models.KeyTypes.SlhDsa;

namespace PkiFuzzer.Core.Services.KeyFuzzing
{
    public sealed class MalformedKeyEncodingService : IMalformedKeyEncodingService
    {
        private static readonly DerObjectIdentifier UnknownAlgorithmOid =
            new("1.3.6.1.4.1.55555.1");

        private static readonly DerObjectIdentifier UnknownPqcParameterSetOid =
            new("1.3.6.1.4.1.55555.2");

        public byte[] MutateSubjectPublicKeyInfo(
            byte[] subjectPublicKeyInfoDer,
            KeyTypeBase keyType,
            MalformedSubjectPublicKeyInfoMode mode)
        {
            ArgumentNullException.ThrowIfNull(subjectPublicKeyInfoDer);
            ArgumentNullException.ThrowIfNull(keyType);

            if (mode == MalformedSubjectPublicKeyInfoMode.None)
            {
                return subjectPublicKeyInfoDer;
            }

            SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.GetInstance(
                Asn1Object.FromByteArray(subjectPublicKeyInfoDer));

            SubjectPublicKeyInfo mutated = mode switch
            {
                MalformedSubjectPublicKeyInfoMode.WrongAlgorithmOid =>
                    WithAlgorithm(spki, new AlgorithmIdentifier(UnknownAlgorithmOid)),

                MalformedSubjectPublicKeyInfoMode.MissingAlgorithmParameters =>
                    WithAlgorithm(spki, new AlgorithmIdentifier(spki.Algorithm.Algorithm)),

                MalformedSubjectPublicKeyInfoMode.NullAlgorithmParameters =>
                    WithAlgorithm(spki, new AlgorithmIdentifier(spki.Algorithm.Algorithm, DerNull.Instance)),

                MalformedSubjectPublicKeyInfoMode.EmptySubjectPublicKeyBitString =>
                    WithPublicKeyBytes(spki, []),

                MalformedSubjectPublicKeyInfoMode.TruncatedSubjectPublicKeyBitString =>
                    WithPublicKeyBytes(spki, Truncate(spki.PublicKey.GetBytes())),

                MalformedSubjectPublicKeyInfoMode.ExtraBytesInSubjectPublicKeyBitString =>
                    WithPublicKeyBytes(spki, AddTrailingGarbage(spki.PublicKey.GetBytes())),

                MalformedSubjectPublicKeyInfoMode.RsaSequenceWithMissingExponent =>
                    MutateRsa(spki, keyType, removeExponent: true),

                MalformedSubjectPublicKeyInfoMode.RsaSequenceWithEvenExponent =>
                    MutateRsa(spki, keyType, evenExponent: true),

                MalformedSubjectPublicKeyInfoMode.EcPointWithInvalidPrefix =>
                    MutateEcPoint(spki, keyType, invalidPrefix: true),

                MalformedSubjectPublicKeyInfoMode.EcPointTruncated =>
                    MutateEcPoint(spki, keyType, truncate: true),

                MalformedSubjectPublicKeyInfoMode.EcCurveOidMismatch =>
                    MutateEcCurveOid(spki, keyType),

                MalformedSubjectPublicKeyInfoMode.PqcParameterSetOidMismatch =>
                    MutatePqcAlgorithmOid(spki, keyType),

                _ => throw new ArgumentOutOfRangeException(
                    nameof(mode),
                    mode,
                    "Unsupported malformed SubjectPublicKeyInfo mode.")
            };

            return mutated.GetDerEncoded();
        }

        private static SubjectPublicKeyInfo WithAlgorithm(SubjectPublicKeyInfo source,
                                                          AlgorithmIdentifier algorithmIdentifier)
        {
            return new SubjectPublicKeyInfo(
                algorithmIdentifier,
                source.PublicKey.GetBytes());
        }

        private static SubjectPublicKeyInfo WithPublicKeyBytes(SubjectPublicKeyInfo source,
                                                               byte[] publicKeyBytes)
        {
            return new SubjectPublicKeyInfo(source.Algorithm, publicKeyBytes);
        }

        private static SubjectPublicKeyInfo MutateRsa(SubjectPublicKeyInfo source,
                                                      KeyTypeBase keyType,
                                                      bool removeExponent = false,
                                                      bool evenExponent = false)
        {
            EnsureKeyType<RsaKeyType>(keyType, "RSA");

            Asn1Sequence rsaPublicKeySequence = Asn1Sequence.GetInstance(
                Asn1Object.FromByteArray(source.PublicKey.GetBytes()));

            if (rsaPublicKeySequence.Count < 2)
            {
                throw new InvalidOperationException(
                    "RSA public key sequence does not contain modulus and exponent.");
            }

            DerInteger modulus = DerInteger.GetInstance(rsaPublicKeySequence[0]);

            Asn1EncodableVector vector = [modulus];

            if (!removeExponent)
            {
                vector.Add(evenExponent
                    ? new DerInteger(4)
                    : DerInteger.GetInstance(rsaPublicKeySequence[1]));
            }

            return WithPublicKeyBytes(source, new DerSequence(vector).GetDerEncoded());
        }

        private static SubjectPublicKeyInfo MutateEcPoint(SubjectPublicKeyInfo source,
                                                          KeyTypeBase keyType,
                                                          bool invalidPrefix = false,
                                                          bool truncate = false)
        {
            EnsureKeyType<EcKeyType>(keyType, "EC");

            byte[] point = source.PublicKey.GetBytes();

            if (point.Length == 0)
            {
                return WithPublicKeyBytes(source, [0x05]);
            }

            if (invalidPrefix)
            {
                byte[] mutated = [.. point];
                mutated[0] = 0x05;

                return WithPublicKeyBytes(source, mutated);
            }

            if (truncate)
            {
                return WithPublicKeyBytes(source, Truncate(point));
            }

            return source;
        }

        private static SubjectPublicKeyInfo MutateEcCurveOid(
            SubjectPublicKeyInfo source,
            KeyTypeBase keyType)
        {
            EnsureKeyType<EcKeyType>(keyType, "EC");

            DerObjectIdentifier currentCurveOid = DerObjectIdentifier.GetInstance(
                source.Algorithm.Parameters);

            DerObjectIdentifier replacementCurveOid =
                currentCurveOid.Equals(SecObjectIdentifiers.SecP384r1)
                    ? SecObjectIdentifiers.SecP256r1
                    : SecObjectIdentifiers.SecP384r1;

            AlgorithmIdentifier mutatedAlgorithm = new(
                X9ObjectIdentifiers.IdECPublicKey,
                replacementCurveOid);

            return WithAlgorithm(source, mutatedAlgorithm);
        }

        private static SubjectPublicKeyInfo MutatePqcAlgorithmOid(
            SubjectPublicKeyInfo source,
            KeyTypeBase keyType)
        {
            if (keyType is not MlDsaKeyType &&
                keyType is not MlKemKeyType &&
                keyType is not SlhDsaKeyType)
            {
                throw new InvalidOperationException(
                    "PQC parameter set OID mismatch can only be used with ML-DSA, ML-KEM or SLH-DSA keys.");
            }

            return WithAlgorithm(source, new AlgorithmIdentifier(UnknownPqcParameterSetOid));
        }

        private static void EnsureKeyType<T>(KeyTypeBase keyType, string displayName)
            where T : KeyTypeBase
        {
            if (keyType is not T)
            {
                throw new InvalidOperationException(
                    $"The selected malformed key encoding mode is only valid for {displayName} keys.");
            }
        }

        private static byte[] Truncate(byte[] value)
        {
            if (value.Length <= 1)
            {
                return [];
            }

            int length = Math.Max(1, value.Length / 2);

            return value[..length];
        }

        private static byte[] AddTrailingGarbage(byte[] value)
        {
            return [.. value, 0xDE, 0xAD, 0xBE, 0xEF];
        }
    }
}