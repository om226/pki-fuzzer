namespace PkiFuzzer.Web.Config
{
    public sealed class ApplicationPathOptions
    {
        public string PathBase { get; init; } = string.Empty;

        public string BaseHref =>
            string.IsNullOrWhiteSpace(PathBase)
                ? "/"
                : $"{PathBase.TrimEnd('/')}/";
    }

}
