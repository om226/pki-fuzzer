using Org.BouncyCastle.Asn1;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    public class BasicConstraintsExtensionValueBuilder : IX509ExtensionValueBuilder
    {
        public Asn1Encodable Build(CertificateExtensionOptionsBase extension, X509ExtensionBuildContext context)
        {
            ArgumentNullException.ThrowIfNull(extension);

            if (extension is not BasicConstraintsExtensionOptions basicConstraints)
            {
                throw new ArgumentException(
                    $"Expected {nameof(BasicConstraintsExtensionOptions)}.",
                    nameof(extension));
            }

            if (basicConstraints.PathLengthConstraint < 0)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(extension),
                    basicConstraints.PathLengthConstraint,
                    "Path length constraint cannot be negative.");
            }

            Asn1EncodableVector vector = [];

            if (basicConstraints.IsCertificateAuthority || basicConstraints.IncludePathLengthConstraint)
            {
                vector.Add(DerBoolean.GetInstance(basicConstraints.IsCertificateAuthority));
            }

            if (basicConstraints.IncludePathLengthConstraint)
            {
                vector.Add(new DerInteger(basicConstraints.PathLengthConstraint));
            }

            return new DerSequence(vector);
        }

        public bool CanHandle(CertificateExtensionOptionsBase extension)
        {
            return extension is BasicConstraintsExtensionOptions;
        }
    }
}
