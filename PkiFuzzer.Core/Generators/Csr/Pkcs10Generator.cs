using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using PkiFuzzer.Core.Interfaces.Csr;
using PkiFuzzer.Core.Models.KeyTypes;

namespace PkiFuzzer.Core.Generators.Csr
{
    public class Pkcs10Generator : IPkcs10Generator
    {
        private string? _signatureAlgorithm;
        private X509Name? _subject;
        private bool _supportsCsrGeneration;

        public Pkcs10CertificationRequest CreatePkcs10CertificationRequest(AsymmetricCipherKeyPair keyPair)
        {
            if (!_supportsCsrGeneration)
            {
                return null!;
            }

            SecureRandom secureRandom = new();

            Asn1SignatureFactory signatureFactory = new(_signatureAlgorithm, keyPair.Private, secureRandom);

            return new Pkcs10CertificationRequest(signatureFactory, _subject, keyPair.Public, DerSet.Empty);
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

        public IPkcs10Generator WithSignatureAlgorithm(string signatureAlgorithm)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(signatureAlgorithm);

            _signatureAlgorithm = signatureAlgorithm;

            return this;
        }
    }
}
