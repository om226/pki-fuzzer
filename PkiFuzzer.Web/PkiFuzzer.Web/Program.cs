using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Options;
using Microsoft.OpenApi;
using PkiFuzzer.Web.Api;
using PkiFuzzer.Web.Components;
using PkiFuzzer.Web.Config;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders =
        ForwardedHeaders.XForwardedFor |
        ForwardedHeaders.XForwardedProto;

    options.KnownIPNetworks.Clear();
    options.KnownProxies.Clear();
});

builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents()
    .AddInteractiveWebAssemblyComponents();

builder.Services.ConfigureHttpJsonOptions(options =>
{
    options.SerializerOptions.Converters.Add(
        new System.Text.Json.Serialization.JsonStringEnumConverter());

    options.SerializerOptions.PropertyNameCaseInsensitive = true;
});

builder.Services.AddEndpointsApiExplorer();

builder.Services.AddSwaggerGen(options =>
{
    options.SwaggerDoc("v1", new OpenApiInfo
    {
        Title = "PkiFuzzer API",
        Version = "v1",
        Description = "HTTP API for generating PKI test artifacts from PkiFuzzer profiles."
    });

    options.AddSecurityDefinition("ApiKey", new OpenApiSecurityScheme
    {
        Description = "Optional API key authentication. Use the X-API-Key header when Api:RequireApiKey is enabled.",
        Name = "X-API-Key",
        In = ParameterLocation.Header,
        Type = SecuritySchemeType.ApiKey
    });
});

builder.Services.AddPkiCoreServices();

string pathBase = NormalizePathBase(builder.Configuration["App:PathBase"]);

builder.Services.AddSingleton(new ApplicationPathOptions
{
    PathBase = pathBase
});

WebApplication app = builder.Build();

app.UseForwardedHeaders();

if (!string.IsNullOrEmpty(pathBase))
{
    app.UsePathBase(pathBase);
}

string openApiDocumentPath = CombinePath(pathBase, "/api-docs/v1/openapi.json");
string openApiServerUrl = string.IsNullOrWhiteSpace(pathBase)
    ? "/"
    : pathBase;

app.UseSwagger(options =>
{
    options.RouteTemplate = "api-docs/{documentName}/openapi.json";

    options.PreSerializeFilters.Add((swagger, request) =>
    {
        swagger.Servers =
        [
            new OpenApiServer
            {
                Url = openApiServerUrl
            }
        ];
    });
});

app.UseSwaggerUI(options =>
{
    options.RoutePrefix = "swagger";
    options.SwaggerEndpoint(openApiDocumentPath, "PkiFuzzer API v1");
    options.DocumentTitle = "PkiFuzzer API - Swagger";
    options.DisplayRequestDuration();
});

app.UseReDoc(options =>
{
    options.RoutePrefix = "redoc";
    options.SpecUrl = openApiDocumentPath;
    options.DocumentTitle = "PkiFuzzer API - Redoc";
});

if (app.Environment.IsDevelopment())
{
    app.UseWebAssemblyDebugging();
}
else
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
}

app.UseWhen(
    context =>
        !context.Request.Path.StartsWithSegments("/api") &&
        !context.Request.Path.StartsWithSegments("/api-docs") &&
        !context.Request.Path.StartsWithSegments("/swagger") &&
        !context.Request.Path.StartsWithSegments("/redoc"),
    branch =>
    {
        branch.UseStatusCodePagesWithReExecute(
            "/not-found",
            createScopeForStatusCodePages: true);
    });

app.UseRouting();

app.UsePkiFuzzerApiKeyAuthentication();

if (app.Environment.IsDevelopment())
{
    app.Use(async (context, next) =>
    {
        Console.WriteLine($"PathBase: {context.Request.PathBase}");
        Console.WriteLine($"Path: {context.Request.Path}");
        Console.WriteLine($"Content-Type: {context.Request.ContentType}");

        await next();
    });
}

app.UseAntiforgery();

PkiFuzzerApiOptions apiOptions =
    app.Services.GetRequiredService<IOptions<PkiFuzzerApiOptions>>().Value;

if (apiOptions.Enabled)
{
    app.MapPkiFuzzerApi();
}

app.MapStaticAssets();

app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode()
    .AddInteractiveWebAssemblyRenderMode()
    .AddAdditionalAssemblies(typeof(PkiFuzzer.Web.Client._Imports).Assembly)
    .WithStaticAssets();

await app.RunAsync();

static string NormalizePathBase(string? pathBase)
{
    if (string.IsNullOrWhiteSpace(pathBase))
    {
        return string.Empty;
    }

    string normalized = pathBase.Trim();

    if (!normalized.StartsWith('/'))
    {
        normalized = "/" + normalized;
    }

    return normalized.TrimEnd('/');
}

static string CombinePath(string pathBase, string path)
{
    if (string.IsNullOrWhiteSpace(pathBase))
    {
        return path;
    }

    return $"{pathBase}{path}";
}