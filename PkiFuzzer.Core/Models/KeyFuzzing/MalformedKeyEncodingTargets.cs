namespace PkiFuzzer.Core.Models.KeyFuzzing
{
    [Flags]
    public enum MalformedKeyEncodingTargets
    {
        None = 0,

        PublicKeyPem = 1,

        CsrSubjectPublicKeyInfo = 2,

        CertificateSubjectPublicKeyInfo = 4
    }
}
