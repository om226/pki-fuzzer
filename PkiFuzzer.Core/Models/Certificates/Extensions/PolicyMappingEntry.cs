namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class PolicyMappingEntry
    {
        public string IssuerDomainPolicyOid { get; set; } = string.Empty;

        public string SubjectDomainPolicyOid { get; set; } = string.Empty;
    }
}
