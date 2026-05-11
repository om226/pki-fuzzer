using Org.BouncyCastle.Asn1;

namespace PkiFuzzer.Core.Constants.Oid
{
    public static class CertificateTransparencyObjectIdentifiers
    {

        /// <summary>
        /// Represents the object identifier (OID) for the Signed Certificate Timestamp (SCT) list X.509 extension as
        /// defined by RFC 6962.
        /// </summary>
        /// <remarks>This OID is used to identify the SCT list extension in X.509 certificates, which is
        /// part of the Certificate Transparency framework. The extension allows certificates to include a list of SCTs
        /// proving inclusion in public logs.</remarks>
        public static readonly DerObjectIdentifier SctListExtension =
            new("1.3.6.1.4.1.11129.2.4.2");

        /// <summary>
        /// Represents the object identifier (OID) for the Certificate Transparency Precertificate Poison X.509 extension as
        /// defined by RFC 6962
        /// </summary>
        public static readonly DerObjectIdentifier PrecertificatePoison =
            new("1.3.6.1.4.1.11129.2.4.3");
    }
}
