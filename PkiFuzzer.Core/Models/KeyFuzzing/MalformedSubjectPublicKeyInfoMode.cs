namespace PkiFuzzer.Core.Models.KeyFuzzing
{
    public enum MalformedSubjectPublicKeyInfoMode
    {
        None = 0,

        WrongAlgorithmOid = 1,
        MissingAlgorithmParameters = 2,
        NullAlgorithmParameters = 3,
        EmptySubjectPublicKeyBitString = 4,
        TruncatedSubjectPublicKeyBitString = 5,
        ExtraBytesInSubjectPublicKeyBitString = 6,

        RsaSequenceWithMissingExponent = 100,
        RsaSequenceWithEvenExponent = 101,

        EcPointWithInvalidPrefix = 200,
        EcPointTruncated = 201,
        EcCurveOidMismatch = 202,

        PqcParameterSetOidMismatch = 300
    }
}