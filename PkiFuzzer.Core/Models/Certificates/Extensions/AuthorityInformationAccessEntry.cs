namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class AuthorityInformationAccessEntry
    {
        public string AccessMethodCode { get; set; } = string.Empty;

        public string AccessMethodDisplayName { get; set; } = string.Empty;

        public string AccessMethodOid { get; set; } = string.Empty;

        public bool IsCustomAccessMethod { get; set; }

        public GeneralNameKind AccessLocationKind { get; set; } =
            GeneralNameKind.UniformResourceIdentifier;

        public string AccessLocationValue { get; set; } = string.Empty;
    }
}