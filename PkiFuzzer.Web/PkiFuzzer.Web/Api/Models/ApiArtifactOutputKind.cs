namespace PkiFuzzer.Web.Api;

public enum ApiArtifactOutputKind
{
    Archive = 0,
    Pkcs10Pem = 1,
    CertificatePem = 2,
    CertificateCrt = 3,
    PublicKeyPem = 4,
    PrivateKeyEncryptedPem = 5,
    Pkcs12 = 6
}