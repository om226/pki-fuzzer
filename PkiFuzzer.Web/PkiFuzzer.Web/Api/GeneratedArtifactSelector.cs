using PkiFuzzer.Core.Constants.Export;
using PkiFuzzer.Core.Interfaces.Archives;
using PkiFuzzer.Core.Models.Export;
using PkiFuzzer.Web.Api.Models;

namespace PkiFuzzer.Web.Api;

public sealed class GeneratedArtifactSelector(IArtifactArchiveBuilder archiveBuilder)
{
    public GeneratedFileResult Select(GeneratedArtifactBundle bundle,
                                      ApiArtifactOutputKind outputKind)
    {
        ArgumentNullException.ThrowIfNull(bundle);

        if (outputKind == ApiArtifactOutputKind.Archive)
        {
            GeneratedArchiveResult archive = archiveBuilder.Build(bundle);

            return new GeneratedFileResult
            {
                FileName = archive.FileName,
                Content = archive.Content,
                ContentType = archive.ContentType
            };
        }

        GeneratedArtifact artifact = FindArtifact(bundle, outputKind);

        return new GeneratedFileResult
        {
            FileName = artifact.FileName,
            Content = artifact.Content,
            ContentType = GetPreferredContentType(outputKind, artifact.ContentType)
        };
    }

    private static GeneratedArtifact FindArtifact(
        GeneratedArtifactBundle bundle,
        ApiArtifactOutputKind outputKind)
    {
        string expectedFileName = GetExpectedFileName(outputKind);

        GeneratedArtifact? artifact = bundle.Artifacts.FirstOrDefault(x =>
            string.Equals(x.FileName, expectedFileName, StringComparison.OrdinalIgnoreCase));

        return artifact ?? throw new InvalidOperationException(
            $"The requested artifact '{outputKind}' was not generated. " +
            $"Available artifacts: {string.Join(", ", bundle.Artifacts.Select(x => x.FileName))}.");
    }

    private static string GetExpectedFileName(ApiArtifactOutputKind outputKind)
    {
        return outputKind switch
        {
            ApiArtifactOutputKind.Pkcs10Pem => IdentityConstants.CsrFileName,
            ApiArtifactOutputKind.CertificatePem => IdentityConstants.CertificateFileName,
            ApiArtifactOutputKind.CertificateCrt => IdentityConstants.CrtFileName,
            ApiArtifactOutputKind.PublicKeyPem => IdentityConstants.PublicKeyFileName,
            ApiArtifactOutputKind.PrivateKeyEncryptedPem => IdentityConstants.PrivateKeyEncryptedFileName,
            ApiArtifactOutputKind.Pkcs12 => IdentityConstants.Pkcs12FileName,

            _ => throw new ArgumentOutOfRangeException(
                nameof(outputKind),
                outputKind,
                $"Unsupported artifact output kind '{outputKind}'.")
        };
    }

    private static string GetPreferredContentType(
        ApiArtifactOutputKind outputKind,
        string fallbackContentType)
    {
        return outputKind switch
        {
            ApiArtifactOutputKind.Pkcs10Pem => "application/pkcs10",
            ApiArtifactOutputKind.CertificatePem => "application/x-pem-file",
            ApiArtifactOutputKind.CertificateCrt => "application/x-x509-ca-cert",
            ApiArtifactOutputKind.PublicKeyPem => "application/x-pem-file",
            ApiArtifactOutputKind.PrivateKeyEncryptedPem => "application/x-pem-file",
            ApiArtifactOutputKind.Pkcs12 => "application/x-pkcs12",
            _ => fallbackContentType
        };
    }
}