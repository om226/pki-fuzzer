using Microsoft.Extensions.Options;
using PkiFuzzer.Core.Interfaces.Archives;
using PkiFuzzer.Core.Interfaces.Export;
using PkiFuzzer.Core.Interfaces.KeyGeneration;
using PkiFuzzer.Core.Interfaces.Profiles;
using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Models.Export;
using PkiFuzzer.Core.Models.KeyGeneration;
using PkiFuzzer.Core.Models.KeyTypes.Ec;
using PkiFuzzer.Core.Models.KeyTypes.MlDsa;
using PkiFuzzer.Core.Models.KeyTypes.MlKem;
using PkiFuzzer.Core.Models.KeyTypes.Rsa;
using PkiFuzzer.Core.Models.KeyTypes.SlhDsa;
using PkiFuzzer.Core.Models.Profiles;
using PkiFuzzer.Web.Api.Models;
using PkiFuzzer.Web.Interfaces.Api;

namespace PkiFuzzer.Web.Api;

public static class PkiFuzzerApiEndpoints
{
    public static IEndpointRouteBuilder MapPkiFuzzerApi(this IEndpointRouteBuilder app)
    {
        RouteGroupBuilder api = app
            .MapGroup("/api/v1")
            .WithTags("PkiFuzzer API")
            .DisableAntiforgery();

        api.MapGet("/health", () =>
        {
            return Results.Ok(new
            {
                status = "ok",
                service = "PkiFuzzer API"
            });
        });

        api.MapGet("/profiles", async (
            ICertificateProfileProvider profileProvider,
            CancellationToken cancellationToken) =>
        {
            IReadOnlyList<CertificateProfileDefinition> profiles =
                await profileProvider.GetProfilesAsync(cancellationToken);

            return Results.Ok(profiles.Select(profile => new
            {
                profile.ProfileCode,
                profile.ProfileVersion,
                profile.DisplayName,
                profile.Description,
                profile.Category,
                complianceLevel = profile.ComplianceLevel.ToString(),
                profile.Output,
                profile.Key,
                profile.Validity,
                profile.Subject,
                extensionCodes = profile.Extensions.Select(x => x.Code).ToArray(),
                profile.Ui
            }));
        });

        api.MapGet("/profiles/{profileCode}", async (
            string profileCode,
            ICertificateProfileProvider profileProvider,
            CancellationToken cancellationToken) =>
        {
            CertificateProfileDefinition? profile =
                await profileProvider.GetProfileAsync(profileCode, cancellationToken);

            return profile is null
                ? Results.NotFound(new ApiErrorResponse
                {
                    Error = $"Profile '{profileCode}' was not found."
                })
                : Results.Ok(profile);
        });

        api.MapGet("/metadata/enums", () =>
        {
            return Results.Ok(new
            {
                outputModes = Enum.GetNames<CertificateOutputMode>(),
                subjectModes = Enum.GetNames<SubjectMode>(),
                subjectFieldEncodings = Enum.GetNames<SubjectFieldEncoding>(),
                subjectMultipleValueModes = Enum.GetNames<SubjectMultipleValueMode>(),
                serialNumberModes = Enum.GetNames<CertificateSerialNumberMode>(),
                issuerSourceModes = Enum.GetNames<CertificateIssuerSourceMode>(),
                profileComplianceLevels = Enum.GetNames<ProfileComplianceLevel>(),
                artifactOutputKinds = Enum.GetNames<ApiArtifactOutputKind>()
            });
        });

        api.MapGet("/capabilities", (ISupportedKeyRegistry keyRegistry) =>
        {
            return Results.Ok(keyRegistry.GetSupportedKeys().Select(keyType =>
            {
                KeyGenSpecBase defaultSpec = keyType.CreateDefaultKeyGenSpec();

                return new
                {
                    keyType.Code,
                    keyType.DisplayName,
                    keyType.SupportsSigning,
                    keyType.SupportsCsrGeneration,
                    keyType.SupportsCertificateGeneration,
                    defaultKeySpec = defaultSpec,
                    keyOptions = GetKeyOptions(keyType),
                    signatureAlgorithms = keyType.SupportsSigning
                        ? keyType.GetSupportedSignatureAlgorithms(defaultSpec)
                        : []
                };
            }));
        });

        api.MapPost("/artifacts/generate-from-profile", async (
            GenerateFromProfileApiRequest request,
            ICertificateProfileProvider profileProvider,
            ICertificateProfileMaterializer profileMaterializer,
            ICertificateBuildRequestApiMapper apiMapper,
            IArtifactsGenerator artifactsGenerator,
            GeneratedArtifactSelector artifactSelector,
            CancellationToken cancellationToken) =>
        {
            if (string.IsNullOrWhiteSpace(request.ProfileCode))
            {
                return Results.BadRequest(new ApiErrorResponse
                {
                    Error = "profileCode is required."
                });
            }

            CertificateProfileDefinition? profile =
                await profileProvider.GetProfileAsync(request.ProfileCode, cancellationToken);

            if (profile is null)
            {
                return Results.NotFound(new ApiErrorResponse
                {
                    Error = $"Profile '{request.ProfileCode}' was not found."
                });
            }

            return GenerateFileResult(
                profile,
                request.Overrides,
                request.Artifact,
                profileMaterializer,
                apiMapper,
                artifactsGenerator,
                artifactSelector);
        })
        .DisableAntiforgery()
        .Accepts<GenerateFromProfileApiRequest>("application/json")
        .Produces(StatusCodes.Status200OK)
        .Produces<ApiErrorResponse>(StatusCodes.Status400BadRequest)
        .Produces<ApiErrorResponse>(StatusCodes.Status404NotFound);

        api.MapPost("/artifacts/generate-from-profile-definition", (
            GenerateFromProfileDefinitionApiRequest request,
            ICertificateProfileMaterializer profileMaterializer,
            ICertificateBuildRequestApiMapper apiMapper,
            IArtifactsGenerator artifactsGenerator,
            GeneratedArtifactSelector artifactSelector) =>
        {
            if (string.IsNullOrWhiteSpace(request.Profile.ProfileCode))
            {
                return Results.BadRequest(new ApiErrorResponse
                {
                    Error = "profile.profileCode is required."
                });
            }

            return GenerateFileResult(
                request.Profile,
                request.Overrides,
                request.Artifact,
                profileMaterializer,
                apiMapper,
                artifactsGenerator,
                artifactSelector);
        })
        .DisableAntiforgery()
        .Accepts<GenerateFromProfileDefinitionApiRequest>("application/json")
        .Produces(StatusCodes.Status200OK)
        .Produces<ApiErrorResponse>(StatusCodes.Status400BadRequest);

        api.MapGet("/help", () =>
        {
            return Results.Ok(new
            {
                title = "PkiFuzzer API",
                description = "The PkiFuzzer API can be used to generate PKI test artifacts programmatically from standard or custom certificate profiles.",
                basePath = "/api/v1",
                endpoints = new[]
                {
            new
            {
                method = "GET",
                path = "/api/v1/health",
                description = "Returns a simple API health response."
            },
            new
            {
                method = "GET",
                path = "/api/v1/profiles",
                description = "Lists available certificate profiles."
            },
            new
            {
                method = "GET",
                path = "/api/v1/profiles/{profileCode}",
                description = "Returns one certificate profile definition."
            },
            new
            {
                method = "GET",
                path = "/api/v1/metadata/enums",
                description = "Returns supported enum values used by the JSON API contract."
            },
            new
            {
                method = "GET",
                path = "/api/v1/capabilities",
                description = "Returns supported key types, key parameters and signature algorithms."
            },
            new
            {
                method = "POST",
                path = "/api/v1/artifacts/generate-from-profile",
                description = "Generates one selected artifact or the full archive from an existing profile."
            },
            new
            {
                method = "POST",
                path = "/api/v1/artifacts/generate-from-profile-definition",
                description = "Generates one selected artifact or the full archive from a profile definition sent in the request body."
            }
        },
                artifactValues = Enum.GetNames<ApiArtifactOutputKind>(),
                example = new
                {
                    profileCode = "rfc5280-root-ca",
                    artifact = "CertificatePem",
                    overrides = new
                    {
                        outputMode = "SelfSignedCertificate",
                        key = new
                        {
                            keyType = "RSA",
                            rsaKeySize = 4096
                        },
                        validity = new
                        {
                            years = 20
                        }
                    }
                }
            });
        })
        .Produces(StatusCodes.Status200OK);

        return app;
    }

    private static IResult GenerateFileResult(CertificateProfileDefinition profile,
                                              CertificateGenerationOverridesApiModel? overrides,
                                              ApiArtifactOutputKind artifact,
                                              ICertificateProfileMaterializer profileMaterializer,
                                              ICertificateBuildRequestApiMapper apiMapper,
                                              IArtifactsGenerator artifactsGenerator,
                                              GeneratedArtifactSelector artifactSelector)
    {
        try
        {
            CertificateBuildRequest buildRequest =
                profileMaterializer.Materialize(profile);

            apiMapper.ApplyOverrides(buildRequest, overrides);

            ValidateBuildRequest(buildRequest);

            GeneratedArtifactBundle bundle =
                artifactsGenerator.Generate(buildRequest);

            GeneratedFileResult selectedArtifact =
                artifactSelector.Select(bundle, artifact);

            return Results.File(
                selectedArtifact.Content,
                selectedArtifact.ContentType,
                selectedArtifact.FileName);
        }
        catch (Exception ex)
        {
            return Results.BadRequest(new ApiErrorResponse
            {
                Error = "Artifact generation failed.",
                Details = ex.Message
            });
        }
    }

    private static void ValidateBuildRequest(CertificateBuildRequest request)
    {
        if (request.Validity.EndDate <= request.Validity.StartDate)
        {
            throw new InvalidOperationException("End date must be after start date.");
        }

        if (request.KeyType is { SupportsSigning: false } &&
            request.OutputMode is CertificateOutputMode.CsrOnly or CertificateOutputMode.SelfSignedCertificate)
        {
            throw new InvalidOperationException(
                $"Key type '{request.KeyType.Code}' does not support CSR or self-signed certificate generation.");
        }
    }

    private static object? GetKeyOptions(object keyType)
    {
        return keyType switch
        {
            RsaKeyType rsa => new
            {
                standardSizes = rsa.StandardSizes
            },

            EcKeyType ec => new
            {
                supportedCurves = ec.SupportedCurves.Select(x => new
                {
                    x.Code,
                    x.DisplayName,
                    x.KeySizeBits,
                    x.Family
                })
            },

            MlDsaKeyType mlDsa => new
            {
                supportedParameterSets = mlDsa.SupportedParameterSets
            },

            MlKemKeyType mlKem => new
            {
                supportedParameterSets = mlKem.SupportedParameterSets
            },

            SlhDsaKeyType slhDsa => new
            {
                supportedParameterSets = slhDsa.SupportedParameterSets
            },

            _ => null
        };
    }
}