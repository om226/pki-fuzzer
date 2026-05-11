using PkiFuzzer.Core.Extensions;

namespace PkiFuzzer.Core.Models.Certificates
{
    public sealed class CertificateValidityOptions
    {
        public DateTime StartDate { get; set; } = DateTime.UtcNow.TruncateToSecond();

        public DateTime EndDate { get; set; } = DateTime.UtcNow.AddYears(1).TruncateToSecond();
    }
}
