using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.X509;
using PkiFuzzer.Core.Interfaces.Issuers;
using PkiFuzzer.Core.Models.Issuers;

namespace PkiFuzzer.Core.Services
{
    public class UploadedCaPkcs12Loader : IUploadedCaPkcs12Loader
    {
        public IssuerMaterial Load(byte[] content, string? password)
        {
            ArgumentNullException.ThrowIfNull(content);

            if (content is null || content.Length == 0)
            {
                throw new InvalidOperationException("Uploaded CA PKCS#12 content is missing.");
            }

            char[] passwordChars = password?.ToCharArray() ?? [];

            Pkcs12StoreBuilder storeBuilder = new();
            Pkcs12Store store = storeBuilder.Build();

            try
            {
                using MemoryStream memoryStream = new(content);
                store.Load(memoryStream, passwordChars);
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException(
                    "Unable to open uploaded CA PKCS#12. The file may be invalid or the password may be incorrect.",
                    ex);
            }

            List<string> keyAliases = [.. store.Aliases.Where(store.IsKeyEntry)];

            if (keyAliases.Count == 0)
            {
                throw new InvalidOperationException(
                    "The uploaded PKCS#12 does not contain any private key entry.");
            }

            if (keyAliases.Count > 1)
            {
                throw new InvalidOperationException(
                    "The uploaded PKCS#12 contains multiple private key entries. This scenario is not supported yet.");
            }

            string alias = keyAliases[0];

            AsymmetricKeyEntry? keyEntry = store.GetKey(alias) ?? throw new InvalidOperationException(
                    $"The private key for alias '{alias}' could not be loaded from the uploaded PKCS#12.");

            X509CertificateEntry? certificateEntry = store.GetCertificate(alias) ?? throw new InvalidOperationException(
                    $"The certificate for alias '{alias}' could not be loaded from the uploaded PKCS#12.");

            X509CertificateEntry[]? certificateChainEntries = store.GetCertificateChain(alias);

            List<X509Certificate> certificateChain = [];
            if (certificateChainEntries is not null)
            {
                certificateChain.AddRange(certificateChainEntries.Select(x => x.Certificate));
            }

            X509Certificate issuerCertificate = certificateEntry.Certificate;

            AsymmetricCipherKeyPair issuerKeyPair = new(
                issuerCertificate.GetPublicKey(),
                keyEntry.Key);

            return new IssuerMaterial
            {
                Certificate = issuerCertificate,
                KeyPair = issuerKeyPair
            };
        }
    }
}
