namespace PkiFuzzer.Web.Api;

public sealed class PkiFuzzerApiOptions
{
    public bool Enabled { get; set; } = true;

    public bool RequireApiKey { get; set; }

    public string? ApiKey { get; set; }
}