using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Interfaces.Csr;
using PkiFuzzer.Core.Models.Certificates.Extensions;
using PkiFuzzer.Core.Models.KeyTypes;

namespace PkiFuzzer.Core.Generators.Csr
{
    public class Pkcs10Generator(IX509ExtensionBuilder extensionBuilder) : IPkcs10Generator
    {
        private string? _signatureAlgorithm;
        private X509Name? _subject;
        private bool _supportsCsrGeneration;
        private bool _includeExtensions;
        private CertificateExtensionsOptions? _extensions;
        private X509ExtensionBuildContext? _extensionBuildContext;

        public Pkcs10CertificationRequest CreatePkcs10CertificationRequest(AsymmetricCipherKeyPair keyPair)
        {
            if (!_supportsCsrGeneration)
            {
                return null!;
            }

            SecureRandom secureRandom = new();

            Asn1SignatureFactory signatureFactory = new(_signatureAlgorithm, keyPair.Private, secureRandom);
            Asn1Set attributes = BuildAttributes();

            return new Pkcs10CertificationRequest(signatureFactory, _subject, keyPair.Public, attributes);
        }

        public IPkcs10Generator SupportsCsrGeneration(KeyTypeBase keyType)
        {
            _supportsCsrGeneration = keyType.SupportsCsrGeneration;

            return this;
        }

        public IPkcs10Generator UseSubject(X509Name? subject)
        {
            _subject = subject;

            return this;
        }

        public IPkcs10Generator WithExtensionRequest(CertificateExtensionsOptions? extensions,
                                                     X509ExtensionBuildContext context,
                                                     bool includeExtensions)
        {
            ArgumentNullException.ThrowIfNull(context);

            _extensions = extensions;
            _extensionBuildContext = context;
            _includeExtensions = includeExtensions;

            return this;
        }

        public IPkcs10Generator WithSignatureAlgorithm(string signatureAlgorithm)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(signatureAlgorithm);

            _signatureAlgorithm = signatureAlgorithm;

            return this;
        }

        private DerSet BuildAttributes()
        {
            if (!_includeExtensions ||
                _extensions is null ||
                _extensions.Extensions.Count == 0 ||
                _extensionBuildContext is null)
            {
                return DerSet.Empty;
            }

            X509Extensions requestedExtensions = extensionBuilder.BuildExtensions(
                _extensions.Extensions,
                _extensionBuildContext);

            AttributePkcs extensionRequestAttribute = new(
                PkcsObjectIdentifiers.Pkcs9AtExtensionRequest,
                new DerSet(requestedExtensions));

            return new DerSet(extensionRequestAttribute);
        }
    }
}
