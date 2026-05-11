using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Constants.Certificates;

namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class IssuerAlternativeNameExtensionOptions : GeneralNamesExtensionOptionsBase
    {
        public override string Oid => X509Extensions.IssuerAlternativeName.Id;

        public override string DisplayName => ExtensionsNames.IssuerAlternativeName;
    }
}
