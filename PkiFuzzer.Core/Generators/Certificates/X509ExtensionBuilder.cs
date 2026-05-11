using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.X509;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Generators.Certificates
{
    public sealed class X509ExtensionBuilder(IEnumerable<IX509ExtensionValueBuilder> valueBuilders) : IX509ExtensionBuilder
    {
        public void AddExtensions(X509V3CertificateGenerator generator,
                                  IReadOnlyCollection<CertificateExtensionOptionsBase> extensions,
                                  X509ExtensionBuildContext context)
        {
            ArgumentNullException.ThrowIfNull(generator);
            ArgumentNullException.ThrowIfNull(extensions);
            ArgumentNullException.ThrowIfNull(context);

            foreach (CertificateExtensionOptionsBase extension in extensions)
            {
                IX509ExtensionValueBuilder valueBuilder = valueBuilders.FirstOrDefault(builder =>
                    builder.CanHandle(extension))
                    ?? throw new NotSupportedException(
                        $"No extension value builder registered for '{extension.GetType().Name}'.");

                DerObjectIdentifier extensionOid = new(extension.Oid);

                if (valueBuilder is IX509RawExtensionValueBuilder rawValueBuilder)
                {
                    generator.AddExtension(
                        extensionOid,
                        extension.Critical,
                        rawValueBuilder.BuildRaw(extension, context));

                    continue;
                }

                generator.AddExtension(
                    extensionOid,
                    extension.Critical,
                    valueBuilder.Build(extension, context));
            }
        }
    }
}
