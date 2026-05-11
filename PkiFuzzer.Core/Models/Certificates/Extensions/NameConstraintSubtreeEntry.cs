namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class NameConstraintSubtreeEntry
    {
        public GeneralNameKind Kind { get; set; } = GeneralNameKind.DnsName;

        public string Value { get; set; } = string.Empty;

        public bool IncludeMinimum { get; set; }

        public int Minimum { get; set; }

        public bool IncludeMaximum { get; set; }

        public int Maximum { get; set; }
    }
}
