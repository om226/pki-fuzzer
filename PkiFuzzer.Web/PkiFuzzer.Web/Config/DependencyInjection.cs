using MudBlazor.Services;
using PkiFuzzer.Core.Generators.Certificates;
using PkiFuzzer.Core.Generators.Certificates.Extensions;
using PkiFuzzer.Core.Generators.Csr;
using PkiFuzzer.Core.Generators.Export;
using PkiFuzzer.Core.Generators.Issuers;
using PkiFuzzer.Core.Generators.KeyGeneration;
using PkiFuzzer.Core.Generators.KeyGeneration.KeyMaterialGeneratorAdapters;
using PkiFuzzer.Core.Generators.KeyMaterialGenerators;
using PkiFuzzer.Core.Interfaces;
using PkiFuzzer.Core.Interfaces.Archives;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Interfaces.Csr;
using PkiFuzzer.Core.Interfaces.Export;
using PkiFuzzer.Core.Interfaces.Issuers;
using PkiFuzzer.Core.Interfaces.KeyFuzzing;
using PkiFuzzer.Core.Interfaces.KeyGeneration;
using PkiFuzzer.Core.Interfaces.Profiles;
using PkiFuzzer.Core.Models.Profiles;
using PkiFuzzer.Core.Services;
using PkiFuzzer.Core.Services.KeyFuzzing;
using PkiFuzzer.Core.Services.Profiles;
using PkiFuzzer.Web.Api;
using PkiFuzzer.Web.Interfaces.Api;
using PkiFuzzer.Web.Services;

namespace PkiFuzzer.Web.Config
{
    public static class DependencyInjection
    {
        public static IServiceCollection AddPkiCoreServices(this IServiceCollection services)
        {
            services.AddMudServices();

            services.AddPkiFuzzerCoreInfrastructure();
            services.AddPkiFuzzerCertificateProfiles();
            services.AddPkiFuzzerCertificateGeneration();
            services.AddPkiFuzzerArtifacts();
            services.AddPkiFuzzerKeyMaterialGenerators();
            services.AddPkiFuzzerKeyMaterialGeneratorAdapters();
            services.AddPkiFuzzerPkcs12Services();
            services.AddPkiFuzzerExtensionBuilders();
            services.AddPkiFuzzerWebServices();
            services.AddPkiFuzzerApi();

            return services;
        }

        private static IServiceCollection AddPkiFuzzerCoreInfrastructure(this IServiceCollection services)
        {
            services.AddSingleton<ISupportedKeyRegistry, SupportedKeyRegistry>();
            services.AddSingleton<IX509SubjectGenerator, X509SubjectGenerator>();
            services.AddSingleton<IMalformedKeyEncodingService, MalformedKeyEncodingService>();

            return services;
        }

        private static IServiceCollection AddPkiFuzzerCertificateProfiles(this IServiceCollection services)
        {
            services.AddOptions<CertificateProfileStorageOptions>()
                .BindConfiguration("Profiles")
                .Validate(options => !string.IsNullOrWhiteSpace(options.StorageDirectory),
                    "Profiles:StorageDirectory is required.");

            services.AddSingleton<ICertificateProfileSerializer, CertificateProfileSerializer>();
            services.AddSingleton<ICertificateProfileValidator, CertificateProfileValidator>();
            services.AddSingleton<ICertificateProfileProvider, FileSystemCertificateProfileProvider>();
            services.AddTransient<ICertificateProfileMaterializer, CertificateProfileMaterializer>();

            return services;
        }

        private static IServiceCollection AddPkiFuzzerCertificateGeneration(this IServiceCollection services)
        {
            services.AddTransient<IX509CertificateGeneratorBuilder, X509CertificateGeneratorBuilder>();
            services.AddTransient<IX509CertificateGenerator, X509CertificateGenerator>();
            services.AddTransient<IPkcs10Generator, Pkcs10Generator>();
            services.AddTransient<IIssuerMaterialResolver, IssuerMaterialResolver>();
            services.AddTransient<IDummyIssuerGenerator, DummyIssuerGenerator>();

            return services;
        }

        private static IServiceCollection AddPkiFuzzerArtifacts(this IServiceCollection services)
        {
            services.AddSingleton<ICryptoArtifactExporter, CryptoArtifactExporter>();
            services.AddSingleton<IArtifactArchiveBuilder, ArtifactArchiveBuilder>();

            services.AddTransient<IGeneratedArtifactMutator, GeneratedArtifactMutator>();
            services.AddTransient<IArtifactsGenerator, ArtifactsGenerator>();

            return services;
        }

        private static IServiceCollection AddPkiFuzzerKeyMaterialGenerators(this IServiceCollection services)
        {
            services.AddTransient<IRsaKeyMaterialGenerator, RsaKeyMaterialGenerator>();
            services.AddTransient<IEcKeyMaterialGenerator, EcKeyMaterialGenerator>();
            services.AddTransient<IMlDsaKeyMaterialGenerator, MlDsaKeyMaterialGenerator>();
            services.AddTransient<ISlhDsaKeyMaterialGenerator, SlhDsaKeyMaterialGenerator>();
            services.AddTransient<IMlKemKeyMaterialGenerator, MlKemKeyMaterialGenerator>();

            return services;
        }

        private static IServiceCollection AddPkiFuzzerKeyMaterialGeneratorAdapters(this IServiceCollection services)
        {
            services.AddTransient<IKeyMaterialGenerator, RsaKeyMaterialGeneratorAdapter>();
            services.AddTransient<IKeyMaterialGenerator, EcKeyMaterialGeneratorAdapter>();
            services.AddTransient<IKeyMaterialGenerator, MlDsaKeyMaterialGeneratorAdapter>();
            services.AddTransient<IKeyMaterialGenerator, SlhDsaKeyMaterialGeneratorAdapter>();
            services.AddTransient<IKeyMaterialGenerator, MlKemKeyMaterialGeneratorAdapter>();

            return services;
        }

        private static IServiceCollection AddPkiFuzzerPkcs12Services(this IServiceCollection services)
        {
            services.AddTransient<IUploadedCaPkcs12Loader, UploadedCaPkcs12Loader>();
            services.AddTransient<IUploadedCaPkcs12Inspector, UploadedCaPkcs12Inspector>();

            return services;
        }

        private static IServiceCollection AddPkiFuzzerExtensionBuilders(this IServiceCollection services)
        {
            services.AddSingleton<IX509ExtensionBuilder, X509ExtensionBuilder>();

            services.AddSingleton<IX509ExtensionValueBuilder, BasicConstraintsExtensionValueBuilder>();
            services.AddSingleton<IX509ExtensionValueBuilder, KeyUsageExtensionValueBuilder>();
            services.AddSingleton<IX509ExtensionValueBuilder, ExtendedKeyUsageExtensionValueBuilder>();
            services.AddSingleton<IX509ExtensionValueBuilder, SubjectAlternativeNameExtensionValueBuilder>();
            services.AddSingleton<IX509ExtensionValueBuilder, SubjectKeyIdentifierExtensionValueBuilder>();
            services.AddSingleton<IX509ExtensionValueBuilder, AuthorityKeyIdentifierExtensionValueBuilder>();
            services.AddSingleton<IX509ExtensionValueBuilder, CrlDistributionPointsExtensionValueBuilder>();
            services.AddSingleton<IX509ExtensionValueBuilder, AuthorityInformationAccessExtensionValueBuilder>();
            services.AddSingleton<IX509ExtensionValueBuilder, CertificatePoliciesExtensionValueBuilder>();
            services.AddSingleton<IX509ExtensionValueBuilder, NameConstraintsExtensionValueBuilder>();
            services.AddSingleton<IX509ExtensionValueBuilder, PolicyMappingsExtensionValueBuilder>();
            services.AddSingleton<IX509ExtensionValueBuilder, PolicyConstraintsExtensionValueBuilder>();
            services.AddSingleton<IX509ExtensionValueBuilder, InhibitAnyPolicyExtensionValueBuilder>();
            services.AddSingleton<IX509ExtensionValueBuilder, FreshestCrlExtensionValueBuilder>();
            services.AddSingleton<IX509ExtensionValueBuilder, SubjectDirectoryAttributesExtensionValueBuilder>();
            services.AddSingleton<IX509ExtensionValueBuilder, PrivateKeyUsagePeriodExtensionValueBuilder>();
            services.AddSingleton<IX509ExtensionValueBuilder, IssuerAlternativeNameExtensionValueBuilder>();
            services.AddSingleton<IX509ExtensionValueBuilder, CtPrecertificatePoisonExtensionValueBuilder>();
            services.AddSingleton<IX509ExtensionValueBuilder, SignedCertificateTimestampListExtensionValueBuilder>();
            services.AddSingleton<IX509ExtensionValueBuilder, CabfOrganizationIdentifierExtensionValueBuilder>();
            services.AddSingleton<IX509ExtensionValueBuilder, CustomExtensionValueBuilder>();

            return services;
        }

        private static IServiceCollection AddPkiFuzzerWebServices(this IServiceCollection services)
        {
            services.AddScoped<IUserDialogService, UserDialogService>();

            return services;
        }

        private static IServiceCollection AddPkiFuzzerApi(this IServiceCollection services)
        {
            services.AddOptions<PkiFuzzerApiOptions>()
                .BindConfiguration("Api");

            services.AddSingleton<ICertificateBuildRequestApiMapper, CertificateBuildRequestApiMapper>();
            services.AddSingleton<GeneratedArtifactSelector>();

            return services;
        }
    }
}