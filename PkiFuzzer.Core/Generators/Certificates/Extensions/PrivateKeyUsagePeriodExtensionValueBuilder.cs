using Org.BouncyCastle.Asn1;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Generators.Certificates.Extensions
{
    public sealed class PrivateKeyUsagePeriodExtensionValueBuilder : IX509ExtensionValueBuilder
    {
        public bool CanHandle(CertificateExtensionOptionsBase extension)
        {
            return extension is PrivateKeyUsagePeriodExtensionOptions;
        }

        public Asn1Encodable Build(CertificateExtensionOptionsBase extension,
                                   X509ExtensionBuildContext context)
        {
            if (extension is not PrivateKeyUsagePeriodExtensionOptions privateKeyUsagePeriod)
            {
                throw new ArgumentException(
                    $"Expected {nameof(PrivateKeyUsagePeriodExtensionOptions)}.",
                    nameof(extension));
            }

            ValidateOptions(privateKeyUsagePeriod);

            Asn1EncodableVector values = [];

            if (privateKeyUsagePeriod.IncludeNotBefore)
            {
                values.Add(CreateTaggedTimeValue(
                    privateKeyUsagePeriod,
                    privateKeyUsagePeriod.NotBefore,
                    correctTagNo: 0));
            }

            if (privateKeyUsagePeriod.IncludeNotAfter)
            {
                values.Add(CreateTaggedTimeValue(
                    privateKeyUsagePeriod,
                    privateKeyUsagePeriod.NotAfter,
                    correctTagNo: 1));
            }

            return new DerSequence(values);
        }

        private static void ValidateOptions(PrivateKeyUsagePeriodExtensionOptions options)
        {
            ArgumentNullException.ThrowIfNull(options);

            if (!options.IncludeNotBefore &&
                !options.IncludeNotAfter &&
                !options.AllowEmptyExtension)
            {
                throw new ArgumentException(
                    "At least one PrivateKeyUsagePeriod field must be included unless empty extension is explicitly allowed.",
                    nameof(options));
            }

            if (options.IncludeNotBefore &&
                options.IncludeNotAfter &&
                options.NotAfter < options.NotBefore &&
                !options.AllowNotAfterBeforeNotBefore)
            {
                throw new ArgumentException(
                    "notAfter must be greater than or equal to notBefore unless invalid ordering is explicitly allowed.",
                    nameof(options));
            }
        }

        private static DerTaggedObject CreateTaggedTimeValue(PrivateKeyUsagePeriodExtensionOptions options,
                                                             DateTime value,
                                                             int correctTagNo)
        {
            int tagNo = GetTagNumber(options, correctTagNo);

            Asn1Encodable timeValue = options.EncodeDatesAsUtcTimeForMalformedTesting
                ? new DerUtcTime(NormalizeToUtc(value), 2049)
                : new DerGeneralizedTime(NormalizeToUtc(value));

            return new DerTaggedObject(
                options.UseExplicitTaggingForMalformedTesting,
                tagNo,
                timeValue);
        }

        private static int GetTagNumber(
            PrivateKeyUsagePeriodExtensionOptions options,
            int correctTagNo)
        {
            if (!options.SwapTagNumbersForMalformedTesting)
            {
                return correctTagNo;
            }

            return correctTagNo == 0 ? 1 : 0;
        }

        private static DateTime NormalizeToUtc(DateTime value)
        {
            return value.Kind switch
            {
                DateTimeKind.Utc => value,
                DateTimeKind.Local => value.ToUniversalTime(),
                _ => DateTime.SpecifyKind(value, DateTimeKind.Utc)
            };
        }
    }
}