using Org.BouncyCastle.Asn1;

namespace PkiFuzzer.Core.Constants.Oid
{
    public static class ExtendedKeyUsageObjectIdentifiers
    {
        /// <summary>
        /// Certificate Transparency Precertificate Signing Certificate EKU.
        /// OID: 1.3.6.1.4.1.11129.2.4.4
        /// </summary>
        public static readonly DerObjectIdentifier CtPrecertificateSigning =
            new("1.3.6.1.4.1.11129.2.4.4");

        /// <summary>
        /// Secure Shell client authentication EKU.
        /// OID: 1.3.6.1.5.5.7.3.21
        /// </summary>
        public static readonly DerObjectIdentifier SecureShellClient =
            new("1.3.6.1.5.5.7.3.21");

        /// <summary>
        /// Secure Shell server authentication EKU.
        /// OID: 1.3.6.1.5.5.7.3.22
        /// </summary>
        public static readonly DerObjectIdentifier SecureShellServer =
            new("1.3.6.1.5.5.7.3.22");

        /// <summary>
        /// BGPsec router certificate EKU.
        /// OID: 1.3.6.1.5.5.7.3.30
        /// </summary>
        public static readonly DerObjectIdentifier BgpsecRouter =
            new("1.3.6.1.5.5.7.3.30");

        /// <summary>
        /// Document signing EKU.
        /// OID: 1.3.6.1.5.5.7.3.36
        /// </summary>
        public static readonly DerObjectIdentifier DocumentSigning =
            new("1.3.6.1.5.5.7.3.36");

        /// <summary>
        /// JSON Web Token EKU.
        /// OID: 1.3.6.1.5.5.7.3.37
        /// </summary>
        public static readonly DerObjectIdentifier Jwt =
            new("1.3.6.1.5.5.7.3.37");

        /// <summary>
        /// JSON Web Signature EKU.
        /// OID: 1.3.6.1.5.5.7.3.38
        /// </summary>
        public static readonly DerObjectIdentifier JsonWebSignature =
            new("1.3.6.1.5.5.7.3.38");

        /// <summary>
        /// OAuth access token signing EKU.
        /// OID: 1.3.6.1.5.5.7.3.39
        /// </summary>
        public static readonly DerObjectIdentifier OAuthAccessTokenSigning =
            new("1.3.6.1.5.5.7.3.39");

        /// <summary>
        /// Microsoft Encrypting File System EKU.
        /// OID: 1.3.6.1.4.1.311.10.3.4
        /// </summary>
        public static readonly DerObjectIdentifier MicrosoftEfs =
            new("1.3.6.1.4.1.311.10.3.4");

        /// <summary>
        /// Microsoft Encrypting File System recovery EKU.
        /// OID: 1.3.6.1.4.1.311.10.3.4.1
        /// </summary>
        public static readonly DerObjectIdentifier MicrosoftEfsRecovery =
            new("1.3.6.1.4.1.311.10.3.4.1");

        /// <summary>
        /// Microsoft document signing EKU.
        /// OID: 1.3.6.1.4.1.311.10.3.12
        /// </summary>
        public static readonly DerObjectIdentifier MicrosoftDocumentSigning =
            new("1.3.6.1.4.1.311.10.3.12");
    }
}