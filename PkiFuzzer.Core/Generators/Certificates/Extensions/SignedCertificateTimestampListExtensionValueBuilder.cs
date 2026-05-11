using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.IO.Pem;
using Org.BouncyCastle.Utilities.Encoders;
using Org.BouncyCastle.X509;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;
using System.Text;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    public sealed class SignedCertificateTimestampListExtensionValueBuilder : IX509ExtensionValueBuilder, IX509RawExtensionValueBuilder
    {
        private const byte SctVersionV1 = 0;
        private const byte CertificateTimestampSignatureType = 0;
        private const ushort X509EntryType = 0;
        private const ushort PrecertEntryType = 1;

        private readonly SecureRandom secureRandom = new();

        public bool CanHandle(CertificateExtensionOptionsBase extension)
        {
            return extension is SignedCertificateTimestampListExtensionOptions;
        }

        public Asn1Encodable Build(CertificateExtensionOptionsBase extension,
                                   X509ExtensionBuildContext context)
        {
            return new DerOctetString(BuildRaw(extension, context));
        }

        public byte[] BuildRaw(CertificateExtensionOptionsBase extension,
                               X509ExtensionBuildContext context)
        {
            if (extension is not SignedCertificateTimestampListExtensionOptions sctList)
            {
                throw new ArgumentException(
                    $"Expected {nameof(SignedCertificateTimestampListExtensionOptions)}.",
                    nameof(extension));
            }

            if (sctList.UseRandomExtensionBytes)
            {
                return CreateRandomBytes(32);
            }

            byte[] listBytes = CreateSignedCertificateTimestampList(sctList, context);

            if (sctList.EncodeAsAsn1Sequence)
            {
                return new DerSequence(new DerOctetString(listBytes)).GetDerEncoded();
            }

            if (sctList.DoubleWrapOctetString)
            {
                return new DerOctetString(listBytes).GetDerEncoded();
            }

            return listBytes;
        }

        private byte[] CreateSignedCertificateTimestampList(SignedCertificateTimestampListExtensionOptions options,
                                                            X509ExtensionBuildContext context)
        {
            options.GeneratedLogPublicKeys.Clear();

            List<byte[]> scts = CreateSignedCertificateTimestamps(options, context);
            byte[] payloadBytes = CreateSignedCertificateTimestampListPayload(options, scts);

            return WrapSignedCertificateTimestampList(options, payloadBytes);
        }

        private List<byte[]> CreateSignedCertificateTimestamps(
            SignedCertificateTimestampListExtensionOptions options,
            X509ExtensionBuildContext context)
        {
            List<byte[]> scts = [];

            if (options.UseEmptySctList)
            {
                return scts;
            }

            foreach (SignedCertificateTimestampOptions sctOptions in options.SignedCertificateTimestamps)
            {
                byte[] sct = CreateSignedCertificateTimestampItem(options, context, sctOptions, scts);
                scts.Add(sct);
            }

            return scts;
        }

        private byte[] CreateSignedCertificateTimestampItem(
            SignedCertificateTimestampListExtensionOptions options,
            X509ExtensionBuildContext context,
            SignedCertificateTimestampOptions sctOptions,
            List<byte[]> existingScts)
        {
            if (sctOptions.DuplicatePreviousSct && existingScts.Count > 0)
            {
                return existingScts[^1];
            }

            return CreateSignedCertificateTimestamp(
                sctOptions,
                context,
                options.GeneratedLogPublicKeys,
                existingScts.Count);
        }

        private static byte[] CreateSignedCertificateTimestampListPayload(SignedCertificateTimestampListExtensionOptions options,
                                                                          IReadOnlyList<byte[]> scts)
        {
            using MemoryStream payload = new();

            if (options.OmitSctItemLengthPrefixes)
            {
                WriteSctsWithoutLengthPrefixes(payload, scts);
            }
            else
            {
                WriteSctsWithLengthPrefixes(payload, scts, options.UseMalformedSctLength);
            }

            WriteOptionalTrailingBytes(payload, options.AddTrailingBytes);

            return payload.ToArray();
        }

        private static void WriteSctsWithoutLengthPrefixes(
            Stream destination,
            IEnumerable<byte[]> scts)
        {
            foreach (byte[] sct in scts)
            {
                destination.Write(sct);
            }
        }

        private static void WriteSctsWithLengthPrefixes(
            Stream destination,
            IReadOnlyList<byte[]> scts,
            bool useMalformedFirstSctLength)
        {
            for (int i = 0; i < scts.Count; i++)
            {
                byte[] sct = scts[i];
                ushort sctLength = GetSctItemLength(sct, i, useMalformedFirstSctLength);

                WriteUInt16(destination, sctLength);
                destination.Write(sct);
            }
        }

        private static ushort GetSctItemLength(
            byte[] sct,
            int index,
            bool useMalformedFirstSctLength)
        {
            ushort length = checked((ushort)sct.Length);

            if (!useMalformedFirstSctLength || index != 0)
            {
                return length;
            }

            return MakeMalformedLength(length);
        }

        private static void WriteOptionalTrailingBytes(
            Stream destination,
            bool addTrailingBytes)
        {
            if (!addTrailingBytes)
            {
                return;
            }

            destination.WriteByte(0xCA);
            destination.WriteByte(0xFE);
        }

        private static byte[] WrapSignedCertificateTimestampList(
            SignedCertificateTimestampListExtensionOptions options,
            byte[] payloadBytes)
        {
            ushort listLength = GetSctListLength(payloadBytes, options.UseMalformedListLength);

            using MemoryStream result = new();

            WriteUInt16(result, listLength);
            result.Write(payloadBytes);

            return result.ToArray();
        }

        private static ushort GetSctListLength(
            byte[] payloadBytes,
            bool useMalformedListLength)
        {
            ushort length = checked((ushort)payloadBytes.Length);

            if (!useMalformedListLength)
            {
                return length;
            }

            return MakeMalformedLength(length);
        }

        private static ushort MakeMalformedLength(ushort length)
        {
            return length == 0
                ? ushort.MaxValue
                : (ushort)(length + 1);
        }

        private byte[] CreateSignedCertificateTimestamp(SignedCertificateTimestampOptions options,
                                                        X509ExtensionBuildContext context,
                                                        ICollection<GeneratedSctLogPublicKeyInfo> generatedLogPublicKeys,
                                                        int sctIndex)
        {
            AsymmetricCipherKeyPair signingKeyPair = GenerateLogKeyPair(options.LogKeyType);
            AsymmetricCipherKeyPair? wrongKeyPair = null;

            if (options.SignatureMode == SctSignatureMode.UseWrongKey ||
                options.LogIdMode == SctLogIdMode.MismatchWithSigningKey)
            {
                wrongKeyPair = GenerateLogKeyPair(options.LogKeyType == SctLogKeyType.EcdsaP256
                    ? SctLogKeyType.Rsa2048
                    : SctLogKeyType.EcdsaP256);
            }

            ulong timestamp = ResolveTimestampMilliseconds(options, context);
            byte[] extensions = options.IncludeExtensions ? DecodeHex(options.ExtensionsHex) : [];
            byte[] logId = ResolveLogId(options, signingKeyPair, wrongKeyPair);
            AsymmetricCipherKeyPair actualSigningKeyPair = ResolveActualSigningKeyPair(options, signingKeyPair, wrongKeyPair);

            AddGeneratedLogPublicKeyInfo(
                generatedLogPublicKeys,
                sctIndex,
                options,
                logId,
                signingKeyPair,
                wrongKeyPair,
                actualSigningKeyPair);

            using MemoryStream sct = new();

            if (options.VersionMode != SctVersionMode.MissingVersionByte)
            {
                sct.WriteByte(ResolveVersion(options.VersionMode));
            }

            sct.Write(logId);
            WriteUInt64(sct, timestamp);

            ushort extensionsLength = checked((ushort)extensions.Length);
            if (options.UseMalformedExtensionsLength)
            {
                extensionsLength = extensionsLength == 0 ? ushort.MaxValue : (ushort)(extensionsLength + 1);
            }

            WriteUInt16(sct, extensionsLength);
            sct.Write(extensions);

            byte[] signatureInput = CreateSignatureInput(timestamp, extensions, context, options.SignatureMode == SctSignatureMode.SignDifferentData);
            byte[] signature = CreateDigitallySigned(options, signingKeyPair, wrongKeyPair, signatureInput);
            sct.Write(signature);

            return sct.ToArray();
        }

        private static AsymmetricCipherKeyPair ResolveActualSigningKeyPair(SignedCertificateTimestampOptions options,
                                                                            AsymmetricCipherKeyPair signingKeyPair,
                                                                            AsymmetricCipherKeyPair? wrongKeyPair)
        {
            return options.SignatureMode == SctSignatureMode.UseWrongKey && wrongKeyPair is not null
                ? wrongKeyPair
                : signingKeyPair;
        }

        private static void AddGeneratedLogPublicKeyInfo(ICollection<GeneratedSctLogPublicKeyInfo> generatedLogPublicKeys,
                                                         int sctIndex,
                                                         SignedCertificateTimestampOptions options,
                                                         byte[] declaredLogId,
                                                         AsymmetricCipherKeyPair configuredLogKeyPair,
                                                         AsymmetricCipherKeyPair? mismatchLogKeyPair,
                                                         AsymmetricCipherKeyPair actualSigningKeyPair)
        {
            AsymmetricKeyParameter? declaredLogPublicKey = ResolveDeclaredLogPublicKey(options, configuredLogKeyPair, mismatchLogKeyPair);
            string declaredLogIdHex = ToHex(declaredLogId);
            string? declaredPublicKeyPem = declaredLogPublicKey is null ? null : ExportPublicKeyPem(declaredLogPublicKey);
            string? declaredPublicKeyLogIdHex = declaredLogPublicKey is null ? null : ToHex(ComputeLogId(declaredLogPublicKey));

            generatedLogPublicKeys.Add(new GeneratedSctLogPublicKeyInfo
            {
                SctIndex = sctIndex,
                DisplayName = options.DisplayName,
                LogKeyType = options.LogKeyType.ToString(),
                DeclaredLogIdHex = declaredLogIdHex,
                DeclaredLogPublicKeyPem = declaredPublicKeyPem,
                SigningLogIdHex = ToHex(ComputeLogId(actualSigningKeyPair.Public)),
                SigningLogPublicKeyPem = ExportPublicKeyPem(actualSigningKeyPair.Public),
                DeclaredLogIdMatchesDeclaredPublicKey = declaredPublicKeyLogIdHex is not null &&
                                                        declaredPublicKeyLogIdHex.Equals(declaredLogIdHex, StringComparison.OrdinalIgnoreCase),
                SignatureUsesDifferentKey = !ComputeLogId(actualSigningKeyPair.Public).SequenceEqual(ComputeLogId(configuredLogKeyPair.Public)),
                HashAlgorithmMode = options.HashAlgorithmMode.ToString(),
                SignatureAlgorithmMode = options.SignatureAlgorithmMode.ToString(),
                SignatureMode = options.SignatureMode.ToString()
            });
        }

        private static AsymmetricKeyParameter? ResolveDeclaredLogPublicKey(SignedCertificateTimestampOptions options,
                                                                           AsymmetricCipherKeyPair configuredLogKeyPair,
                                                                           AsymmetricCipherKeyPair? mismatchLogKeyPair)
        {
            return options.LogIdMode switch
            {
                SctLogIdMode.FromLogPublicKey => configuredLogKeyPair.Public,
                SctLogIdMode.MismatchWithSigningKey => mismatchLogKeyPair?.Public,
                _ => null
            };
        }

        private static string ExportPublicKeyPem(AsymmetricKeyParameter publicKey)
        {
            SubjectPublicKeyInfo publicKeyInfo = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(publicKey);
            PemObject pemObject = new("PUBLIC KEY", publicKeyInfo.GetEncoded());

            using StringWriter stringWriter = new();
            PemWriter pemWriter = new(stringWriter);
            pemWriter.WriteObject(pemObject);
            pemWriter.Writer.Flush();

            return stringWriter.ToString();
        }

        private static string ToHex(byte[] bytes)
        {
            StringBuilder builder = new(bytes.Length * 2);

            foreach (byte value in bytes)
            {
                builder.Append(value.ToString("x2"));
            }

            return builder.ToString();
        }

        private byte[] CreateDigitallySigned(SignedCertificateTimestampOptions options,
                                             AsymmetricCipherKeyPair signingKeyPair,
                                             AsymmetricCipherKeyPair? wrongKeyPair,
                                             byte[] signatureInput)
        {
            byte hashAlgorithm = ResolveHashAlgorithmCode(options.HashAlgorithmMode);
            byte signatureAlgorithm = ResolveSignatureAlgorithmCode(options.SignatureAlgorithmMode, options.LogKeyType);
            byte[] signatureBytes = options.SignatureMode switch
            {
                SctSignatureMode.Empty => [],
                SctSignatureMode.RandomBytes => CreateRandomBytes(64),
                _ => Sign(signatureInput, options, signingKeyPair, wrongKeyPair)
            };

            if (options.SignatureMode == SctSignatureMode.Truncated && signatureBytes.Length > 0)
            {
                signatureBytes = [.. signatureBytes.Take(Math.Max(1, signatureBytes.Length / 2))];
            }

            if (options.SignatureMode == SctSignatureMode.CorruptOneByte && signatureBytes.Length > 0)
            {
                signatureBytes[0] ^= 0x01;
            }

            using MemoryStream digitallySigned = new();
            digitallySigned.WriteByte(hashAlgorithm);
            digitallySigned.WriteByte(signatureAlgorithm);
            WriteUInt16(digitallySigned, checked((ushort)signatureBytes.Length));
            digitallySigned.Write(signatureBytes);

            return digitallySigned.ToArray();
        }

        private static byte[] Sign(byte[] signatureInput,
                                   SignedCertificateTimestampOptions options,
                                   AsymmetricCipherKeyPair signingKeyPair,
                                   AsymmetricCipherKeyPair? wrongKeyPair)
        {
            AsymmetricCipherKeyPair actualKeyPair = options.SignatureMode == SctSignatureMode.UseWrongKey && wrongKeyPair is not null
                ? wrongKeyPair
                : signingKeyPair;

            string algorithm = ResolveSignerName(options, actualKeyPair.Private);
            ISigner signer = SignerUtilities.GetSigner(algorithm);
            signer.Init(true, actualKeyPair.Private);
            signer.BlockUpdate(signatureInput, 0, signatureInput.Length);

            return signer.GenerateSignature();
        }

        private static string ResolveSignerName(SignedCertificateTimestampOptions options,
                                                AsymmetricKeyParameter privateKey)
        {
            string hashName = options.HashAlgorithmMode switch
            {
                SctHashAlgorithmMode.Sha384 => "SHA384",
                SctHashAlgorithmMode.Sha512 => "SHA512",
                _ => "SHA256"
            };

            bool useRsa = privateKey is RsaKeyParameters;
            return useRsa ? $"{hashName}withRSA" : $"{hashName}withECDSA";
        }

        private static byte[] CreateSignatureInput(ulong timestamp,
                                                   byte[] extensions,
                                                   X509ExtensionBuildContext context,
                                                   bool signDifferentData)
        {
            using MemoryStream input = new();
            input.WriteByte(SctVersionV1);
            input.WriteByte(CertificateTimestampSignatureType);
            WriteUInt64(input, timestamp);
            WriteUInt16(input, signDifferentData ? PrecertEntryType : X509EntryType);

            byte[] certificateLikeData = CreateCertificateLikeData(context, signDifferentData);
            WriteUInt24(input, certificateLikeData.Length);
            input.Write(certificateLikeData);

            WriteUInt16(input, checked((ushort)extensions.Length));
            input.Write(extensions);

            return input.ToArray();
        }

        private static byte[] CreateCertificateLikeData(X509ExtensionBuildContext context,
                                                        bool signDifferentData)
        {
            using MemoryStream data = new();

            WriteLengthPrefixedUtf8(data, context.SubjectName?.ToString() ?? string.Empty);
            WriteLengthPrefixedUtf8(data, context.IssuerName?.ToString() ?? string.Empty);
            WriteLengthPrefixedUtf8(data, context.CertificateSerialNumber?.ToString() ?? string.Empty);
            WriteLengthPrefixedUtf8(data, context.NotBefore?.ToUniversalTime().ToString("O") ?? string.Empty);
            WriteLengthPrefixedUtf8(data, context.NotAfter?.ToUniversalTime().ToString("O") ?? string.Empty);

            SubjectPublicKeyInfo subjectPublicKeyInfo = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(context.SubjectPublicKey);
            byte[] publicKeyInfo = subjectPublicKeyInfo.GetDerEncoded();
            WriteUInt24(data, publicKeyInfo.Length);
            data.Write(publicKeyInfo);

            if (signDifferentData)
            {
                data.WriteByte(0xFF);
            }

            return data.ToArray();
        }

        private byte[] ResolveLogId(SignedCertificateTimestampOptions options,
                                    AsymmetricCipherKeyPair signingKeyPair,
                                    AsymmetricCipherKeyPair? wrongKeyPair)
        {
            return options.LogIdMode switch
            {
                SctLogIdMode.AllZeroes => new byte[32],
                SctLogIdMode.Random32Bytes => CreateRandomBytes(32),
                SctLogIdMode.ThirtyOneBytes => CreateRandomBytes(31),
                SctLogIdMode.ThirtyThreeBytes => CreateRandomBytes(33),
                SctLogIdMode.MismatchWithSigningKey when wrongKeyPair is not null => ComputeLogId(wrongKeyPair.Public),
                _ => ComputeLogId(signingKeyPair.Public)
            };
        }

        private static byte[] ComputeLogId(AsymmetricKeyParameter publicKey)
        {
            SubjectPublicKeyInfo subjectPublicKeyInfo = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(publicKey);
            byte[] encoded = subjectPublicKeyInfo.GetDerEncoded();
            Sha256Digest digest = new();
            digest.BlockUpdate(encoded, 0, encoded.Length);
            byte[] output = new byte[digest.GetDigestSize()];
            digest.DoFinal(output, 0);

            return output;
        }

        private AsymmetricCipherKeyPair GenerateLogKeyPair(SctLogKeyType keyType)
        {
            if (keyType == SctLogKeyType.Rsa2048)
            {
                RsaKeyPairGenerator rsa = new();
                rsa.Init(new KeyGenerationParameters(secureRandom, 2048));
                return rsa.GenerateKeyPair();
            }

            ECKeyPairGenerator ec = new();
            DerObjectIdentifier curveOid = SecObjectIdentifiers.SecP256r1;
            ec.Init(new ECKeyGenerationParameters(curveOid, secureRandom));
            return ec.GenerateKeyPair();
        }

        private static ulong ResolveTimestampMilliseconds(SignedCertificateTimestampOptions options,
                                                          X509ExtensionBuildContext context)
        {
            if (options.TimestampMode == SctTimestampMode.RawUInt64)
            {
                return options.RawTimestampMilliseconds ?? ulong.MaxValue;
            }

            DateTime timestampUtc = options.TimestampMode switch
            {
                SctTimestampMode.CertificateNotBeforeMinusOneDay => (context.NotBefore ?? DateTime.UtcNow).AddDays(-1),
                SctTimestampMode.CertificateNotBefore => context.NotBefore ?? DateTime.UtcNow,
                SctTimestampMode.CertificateNotAfterPlusOneDay => (context.NotAfter ?? DateTime.UtcNow).AddDays(1),
                SctTimestampMode.FutureOneDay => DateTime.UtcNow.AddDays(1),
                SctTimestampMode.FutureTenYears => DateTime.UtcNow.AddYears(10),
                SctTimestampMode.UnixEpoch => DateTime.UnixEpoch,
                SctTimestampMode.OneMillisecondAfterUnixEpoch => DateTime.UnixEpoch.AddMilliseconds(1),
                SctTimestampMode.CustomUtc => options.CustomTimestampUtc ?? DateTime.UtcNow,
                _ => DateTime.UtcNow
            };

            timestampUtc = DateTime.SpecifyKind(timestampUtc, DateTimeKind.Utc);
            long milliseconds = new DateTimeOffset(timestampUtc).ToUnixTimeMilliseconds();

            return milliseconds < 0 ? 0 : (ulong)milliseconds;
        }

        private static byte ResolveVersion(SctVersionMode versionMode)
        {
            return versionMode switch
            {
                SctVersionMode.V2 => 1,
                SctVersionMode.Unknown255 => 255,
                _ => SctVersionV1
            };
        }

        private static byte ResolveHashAlgorithmCode(SctHashAlgorithmMode mode)
        {
            return mode switch
            {
                SctHashAlgorithmMode.Sha384 => 5,
                SctHashAlgorithmMode.Sha512 => 6,
                SctHashAlgorithmMode.Unknown255 => 255,
                _ => 4
            };
        }

        private static byte ResolveSignatureAlgorithmCode(SctSignatureAlgorithmMode mode,
                                                          SctLogKeyType logKeyType)
        {
            return mode switch
            {
                SctSignatureAlgorithmMode.Rsa => 1,
                SctSignatureAlgorithmMode.Ecdsa => 3,
                SctSignatureAlgorithmMode.Unknown255 => 255,
                _ => logKeyType == SctLogKeyType.Rsa2048 ? (byte)1 : (byte)3
            };
        }

        private byte[] CreateRandomBytes(int length)
        {
            byte[] bytes = new byte[length];
            secureRandom.NextBytes(bytes);
            return bytes;
        }

        private static byte[] DecodeHex(string? hex)
        {
            string normalized = new([.. (hex ?? string.Empty).Where(c => !char.IsWhiteSpace(c) && c != ':' && c != '-')]);

            if (normalized.Length == 0)
            {
                return [];
            }

            if (normalized.Length % 2 != 0)
            {
                normalized = "0" + normalized;
            }

            return Hex.Decode(normalized);
        }

        private static void WriteLengthPrefixedUtf8(Stream stream, string value)
        {
            byte[] bytes = System.Text.Encoding.UTF8.GetBytes(value);
            WriteUInt16(stream, checked((ushort)bytes.Length));
            stream.Write(bytes);
        }

        private static void WriteUInt16(Stream stream, int value)
        {
            stream.WriteByte((byte)((value >> 8) & 0xFF));
            stream.WriteByte((byte)(value & 0xFF));
        }

        private static void WriteUInt24(Stream stream, int value)
        {
            stream.WriteByte((byte)((value >> 16) & 0xFF));
            stream.WriteByte((byte)((value >> 8) & 0xFF));
            stream.WriteByte((byte)(value & 0xFF));
        }

        private static void WriteUInt64(Stream stream, ulong value)
        {
            for (int shift = 56; shift >= 0; shift -= 8)
            {
                stream.WriteByte((byte)((value >> shift) & 0xFF));
            }
        }
    }
}
