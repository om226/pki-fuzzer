namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public enum SctVersionMode
    {
        V1,
        V2,
        Unknown255,
        MissingVersionByte
    }

    public enum SctLogKeyType
    {
        EcdsaP256,
        Rsa2048
    }

    public enum SctTimestampMode
    {
        CurrentTime,
        CertificateNotBeforeMinusOneDay,
        CertificateNotBefore,
        CertificateNotAfterPlusOneDay,
        FutureOneDay,
        FutureTenYears,
        UnixEpoch,
        OneMillisecondAfterUnixEpoch,
        CustomUtc,
        RawUInt64
    }

    public enum SctLogIdMode
    {
        FromLogPublicKey,
        AllZeroes,
        Random32Bytes,
        ThirtyOneBytes,
        ThirtyThreeBytes,
        MismatchWithSigningKey
    }

    public enum SctHashAlgorithmMode
    {
        Sha256,
        Sha384,
        Sha512,
        Unknown255
    }

    public enum SctSignatureAlgorithmMode
    {
        MatchLogKey,
        Rsa,
        Ecdsa,
        Unknown255
    }

    public enum SctSignatureMode
    {
        Valid,
        Empty,
        Truncated,
        CorruptOneByte,
        RandomBytes,
        SignDifferentData,
        UseWrongKey
    }
}