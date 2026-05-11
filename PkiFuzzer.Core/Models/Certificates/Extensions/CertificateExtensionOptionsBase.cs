namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public abstract class CertificateExtensionOptionsBase
    {
        public abstract string Oid { get; }

        public abstract string DisplayName { get; }

        public bool Critical { get; set; }
    }
}
