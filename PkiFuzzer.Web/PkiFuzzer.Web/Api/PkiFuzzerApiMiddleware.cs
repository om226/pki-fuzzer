using Microsoft.Extensions.Options;
using PkiFuzzer.Web.Api.Models;

namespace PkiFuzzer.Web.Api;

public static class PkiFuzzerApiMiddleware
{
    private const string ApiKeyHeaderName = "X-API-Key";

    public static IApplicationBuilder UsePkiFuzzerApiKeyAuthentication(this IApplicationBuilder app)
    {
        return app.UseWhen(
            context => context.Request.Path.StartsWithSegments("/api"),
            branch =>
            {
                branch.Use(async (context, next) =>
                {
                    IOptions<PkiFuzzerApiOptions> optionsAccessor =
                        context.RequestServices.GetRequiredService<IOptions<PkiFuzzerApiOptions>>();

                    PkiFuzzerApiOptions options = optionsAccessor.Value;

                    if (!options.RequireApiKey)
                    {
                        await next(context);
                        return;
                    }

                    if (string.IsNullOrWhiteSpace(options.ApiKey))
                    {
                        context.Response.StatusCode = StatusCodes.Status500InternalServerError;
                        await context.Response.WriteAsJsonAsync(new ApiErrorResponse
                        {
                            Error = "API key authentication is enabled, but Api:ApiKey is not configured."
                        });
                        return;
                    }

                    string? providedApiKey = context.Request.Headers[ApiKeyHeaderName];

                    if (!string.Equals(providedApiKey, options.ApiKey, StringComparison.Ordinal))
                    {
                        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                        await context.Response.WriteAsJsonAsync(new ApiErrorResponse
                        {
                            Error = "Invalid or missing API key."
                        });
                        return;
                    }

                    await next(context);
                });
            });
    }
}