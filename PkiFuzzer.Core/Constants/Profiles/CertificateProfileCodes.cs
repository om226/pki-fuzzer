namespace PkiFuzzer.Core.Constants.Profiles
{
    public static class CertificateProfileCodes
    {
        public const string Rfc5280RootCa = "rfc5280-root-ca";
        public const string Rfc5280SubordinateCa = "rfc5280-subordinate-ca";
        public const string Rfc5280TlsServer = "rfc5280-tls-server";
        public const string Rfc5280ClientAuth = "rfc5280-client-auth";
        public const string CabfTlsDv = "cabf-tls-dv";
        public const string CabfTlsOv = "cabf-tls-ov";
        public const string CabfTlsEv = "cabf-tls-ev";
        public const string CabfTechnicallyConstrainedSubCa = "cabf-tls-technically-constrained-subca";
        public const string OcspResponder = "ocsp-responder";
        public const string CodeSigningBasic = "code-signing-basic";
    }
}