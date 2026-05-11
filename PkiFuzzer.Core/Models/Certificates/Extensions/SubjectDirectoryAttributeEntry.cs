namespace PkiFuzzer.Core.Models.Certificates.Extensions
{
    public sealed class SubjectDirectoryAttributeEntry
    {
        public string? AttributeOid { get; set; }

        public string? DisplayName { get; set; }

        public string? Prefix { get; set; }

        public string? Content { get; set; }

        public SubjectDirectoryAttributeValueEncoding Encoding { get; set; } =
            SubjectDirectoryAttributeValueEncoding.Utf8String;

        public bool UsePrefixAndContentFormat { get; set; } = true;

        public string EffectiveValue
        {
            get
            {
                string prefix = Prefix?.Trim() ?? string.Empty;
                string content = Content?.Trim() ?? string.Empty;

                if (!UsePrefixAndContentFormat)
                {
                    return content;
                }

                if (string.IsNullOrWhiteSpace(prefix))
                {
                    return content;
                }

                if (string.IsNullOrWhiteSpace(content))
                {
                    return prefix;
                }

                return $"{prefix} {content}";
            }
        }
    }
}