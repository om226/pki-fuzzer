using PkiFuzzer.Core.Models;
using PkiFuzzer.Core.Models.KeyGeneration;

namespace PkiFuzzer.Core.Models.KeyTypes
{
    public abstract class KeyTypeBase
    {
        public abstract string Code { get; }

        public abstract string DisplayName { get; }

        public virtual bool SupportsSigning => true;

        public virtual bool SupportsCertificateGeneration => true;

        public virtual bool SupportsCsrGeneration => true;

        public abstract KeyGenSpecBase CreateDefaultKeyGenSpec();

        public virtual IReadOnlyList<SignatureAlgorithmOption> GetSupportedSignatureAlgorithms(KeyGenSpecBase keySpec)
        {
            return [];
        }

        public virtual IReadOnlyList<SignatureAlgorithmOption> GetSupportedSignatureAlgorithmsForCsr(KeyGenSpecBase keySpec)
        {
            return [.. GetSupportedSignatureAlgorithms(keySpec).Where(x => x.AllowedForCsr)];
        }

        public virtual IReadOnlyList<SignatureAlgorithmOption> GetSupportedSignatureAlgorithmsForCertificate(KeyGenSpecBase keySpec)
        {
            return [.. GetSupportedSignatureAlgorithms(keySpec).Where(x => x.AllowedForCertificate)];
        }

        public override string ToString() => DisplayName;
    }
}