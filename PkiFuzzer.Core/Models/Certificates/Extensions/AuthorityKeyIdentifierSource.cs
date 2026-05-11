namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public enum AuthorityKeyIdentifierSource
    {
        DerivedFromIssuerPublicKey = 0,
        IssuerNameAndSerial = 1,
        CustomKeyIdentifierHex = 2
    }
}
