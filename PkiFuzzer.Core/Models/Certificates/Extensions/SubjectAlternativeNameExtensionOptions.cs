using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Constants.Certificates;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class SubjectAlternativeNameExtensionOptions : GeneralNamesExtensionOptionsBase
    {
        public override string Oid => X509Extensions.SubjectAlternativeName.Id;

        public override string DisplayName => ExtensionsNames.SubjectAlternativeName;
    }
}
