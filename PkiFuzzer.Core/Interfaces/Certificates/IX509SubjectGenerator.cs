using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Models.Certificates;

namespace PkiFuzzer.Core.Interfaces.Certificates
{
    public interface IX509SubjectGenerator
    {
        X509Name ConstructSubject(CertificateSubjectOptions subjectOptions);
        X509Name CreateEmptySubject();
    }
}
