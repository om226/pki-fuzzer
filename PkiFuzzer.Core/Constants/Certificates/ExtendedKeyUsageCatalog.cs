using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Constants.Oid;
using PkiFuzzer.Core.Models.Certificates;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Constants.Certificates
{
    public static class ExtendedKeyUsageCatalog
    {
        public static ExtendedKeyUsageCatalogItem AnyExtendedKeyUsage { get; } = new()
        {
            Code = "anyExtendedKeyUsage",
            Oid = KeyPurposeID.AnyExtendedKeyUsage.Id,
            DisplayName = "Any Extended Key Usage",
            Description = "Special EKU value that indicates any extended key usage.",
            Category = ExtendedKeyUsageCategory.Common
        };

        public static ExtendedKeyUsageCatalogItem ServerAuth { get; } = new()
        {
            Code = "serverAuth",
            Oid = KeyPurposeID.id_kp_serverAuth.Id,
            DisplayName = "TLS Web Server Authentication",
            Description = "Authentication of a TLS server.",
            Category = ExtendedKeyUsageCategory.Common
        };

        public static ExtendedKeyUsageCatalogItem ClientAuth { get; } = new()
        {
            Code = "clientAuth",
            Oid = KeyPurposeID.id_kp_clientAuth.Id,
            DisplayName = "TLS Web Client Authentication",
            Description = "Authentication of a TLS client.",
            Category = ExtendedKeyUsageCategory.Common
        };

        public static ExtendedKeyUsageCatalogItem CodeSigning { get; } = new()
        {
            Code = "codeSigning",
            Oid = KeyPurposeID.id_kp_codeSigning.Id,
            DisplayName = "Code Signing",
            Description = "Signing executable code or software artifacts.",
            Category = ExtendedKeyUsageCategory.Common
        };

        public static ExtendedKeyUsageCatalogItem EmailProtection { get; } = new()
        {
            Code = "emailProtection",
            Oid = KeyPurposeID.id_kp_emailProtection.Id,
            DisplayName = "E-mail Protection",
            Description = "S/MIME e-mail protection.",
            Category = ExtendedKeyUsageCategory.Common
        };

        public static ExtendedKeyUsageCatalogItem TimeStamping { get; } = new()
        {
            Code = "timeStamping",
            Oid = KeyPurposeID.id_kp_timeStamping.Id,
            DisplayName = "Time Stamping",
            Description = "Timestamping authority usage.",
            Category = ExtendedKeyUsageCategory.Common
        };

        public static ExtendedKeyUsageCatalogItem OcspSigning { get; } = new()
        {
            Code = "ocspSigning",
            Oid = KeyPurposeID.id_kp_OCSPSigning.Id,
            DisplayName = "OCSP Signing",
            Description = "Signing OCSP responses.",
            Category = ExtendedKeyUsageCategory.Common
        };

        public static ExtendedKeyUsageCatalogItem IpsecEndSystem { get; } = new()
        {
            Code = "ipsecEndSystem",
            Oid = KeyPurposeID.id_kp_ipsecEndSystem.Id,
            DisplayName = "IPsec End System",
            Description = "Obsolete IPsec end system EKU.",
            Category = ExtendedKeyUsageCategory.Deprecated,
            IsDeprecated = true
        };

        public static ExtendedKeyUsageCatalogItem IpsecTunnel { get; } = new()
        {
            Code = "ipsecTunnel",
            Oid = KeyPurposeID.id_kp_ipsecTunnel.Id,
            DisplayName = "IPsec Tunnel",
            Description = "Obsolete IPsec tunnel EKU.",
            Category = ExtendedKeyUsageCategory.Deprecated,
            IsDeprecated = true
        };

        public static ExtendedKeyUsageCatalogItem IpsecUser { get; } = new()
        {
            Code = "ipsecUser",
            Oid = KeyPurposeID.id_kp_ipsecUser.Id,
            DisplayName = "IPsec User",
            Description = "Obsolete IPsec user EKU.",
            Category = ExtendedKeyUsageCategory.Deprecated,
            IsDeprecated = true
        };

        public static ExtendedKeyUsageCatalogItem Dvcs { get; } = new()
        {
            Code = "dvcs",
            Oid = KeyPurposeID.id_kp_dvcs.Id,
            DisplayName = "DVCS",
            Description = "Data Validation and Certification Server.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem SbgpCertAaServerAuth { get; } = new()
        {
            Code = "sbgpCertAAServerAuth",
            Oid = KeyPurposeID.id_kp_sbgpCertAAServerAuth.Id,
            DisplayName = "SBGP Certificate AA Server Authentication",
            Description = "Secure BGP certificate authority server authentication.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem ScvpResponder { get; } = new()
        {
            Code = "scvpResponder",
            Oid = KeyPurposeID.id_kp_scvp_responder.Id,
            DisplayName = "SCVP Responder",
            Description = "Obsolete SCVP responder EKU.",
            Category = ExtendedKeyUsageCategory.Deprecated,
            IsDeprecated = true
        };

        public static ExtendedKeyUsageCatalogItem EapOverPpp { get; } = new()
        {
            Code = "eapOverPPP",
            Oid = KeyPurposeID.id_kp_eapOverPPP.Id,
            DisplayName = "EAP over PPP",
            Description = "EAP over PPP authentication.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem EapOverLan { get; } = new()
        {
            Code = "eapOverLAN",
            Oid = KeyPurposeID.id_kp_eapOverLAN.Id,
            DisplayName = "EAP over LAN",
            Description = "EAP over LAN authentication.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem ScvpServer { get; } = new()
        {
            Code = "scvpServer",
            Oid = KeyPurposeID.id_kp_scvpServer.Id,
            DisplayName = "SCVP Server",
            Description = "SCVP server authentication.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem ScvpClient { get; } = new()
        {
            Code = "scvpClient",
            Oid = KeyPurposeID.id_kp_scvpClient.Id,
            DisplayName = "SCVP Client",
            Description = "SCVP client authentication.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem IpsecIke { get; } = new()
        {
            Code = "ipsecIKE",
            Oid = KeyPurposeID.id_kp_ipsecIKE.Id,
            DisplayName = "IPsec IKE",
            Description = "IPsec IKE intermediate usage.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem CapwapAc { get; } = new()
        {
            Code = "capwapAC",
            Oid = KeyPurposeID.id_kp_capwapAC.Id,
            DisplayName = "CAPWAP AC",
            Description = "CAPWAP access controller usage.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem CapwapWtp { get; } = new()
        {
            Code = "capwapWTP",
            Oid = KeyPurposeID.id_kp_capwapWTP.Id,
            DisplayName = "CAPWAP WTP",
            Description = "CAPWAP wireless termination point usage.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem CmcCa { get; } = new()
        {
            Code = "cmcCA",
            Oid = KeyPurposeID.id_kp_cmcCA.Id,
            DisplayName = "CMC CA",
            Description = "CMC certification authority usage.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem CmcRa { get; } = new()
        {
            Code = "cmcRA",
            Oid = KeyPurposeID.id_kp_cmcRA.Id,
            DisplayName = "CMC RA",
            Description = "CMC registration authority usage.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem CmKga { get; } = new()
        {
            Code = "cmKGA",
            Oid = KeyPurposeID.id_kp_cmKGA.Id,
            DisplayName = "CMC KGA",
            Description = "CMC key generation authority usage.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem MacAddress { get; } = new()
        {
            Code = "macAddress",
            Oid = KeyPurposeID.id_kp_macAddress.Id,
            DisplayName = "MAC Address",
            Description = "MAC address related key purpose.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem PkinitAuthData { get; } = new()
        {
            Code = "pkinitAuthData",
            Oid = KeyPurposeID.id_pkinit_authData.Id,
            DisplayName = "PKINIT Authorization Data",
            Description = "PKINIT authorization data usage.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem PkinitDhKeyData { get; } = new()
        {
            Code = "pkinitDHKeyData",
            Oid = KeyPurposeID.id_pkinit_DHKeyData.Id,
            DisplayName = "PKINIT DH Key Data",
            Description = "PKINIT Diffie-Hellman key data usage.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem PkinitRKeyData { get; } = new()
        {
            Code = "pkinitRKeyData",
            Oid = KeyPurposeID.id_pkinit_rkeyData.Id,
            DisplayName = "PKINIT Reply Key Data",
            Description = "PKINIT reply key data usage.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem PkinitClientAuth { get; } = new()
        {
            Code = "pkinitClientAuth",
            Oid = KeyPurposeID.keyPurposeClientAuth.Id,
            DisplayName = "PKINIT Client Authentication",
            Description = "PKINIT client authentication usage.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem PkinitKdc { get; } = new()
        {
            Code = "pkinitKdc",
            Oid = KeyPurposeID.keyPurposeKdc.Id,
            DisplayName = "PKINIT KDC",
            Description = "PKINIT KDC authentication usage.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem MicrosoftSmartCardLogon { get; } = new()
        {
            Code = "msSmartCardLogon",
            Oid = KeyPurposeID.id_kp_smartcardlogon.Id,
            DisplayName = "Microsoft Smart Card Logon",
            Description = "Microsoft smart card logon EKU.",
            Category = ExtendedKeyUsageCategory.VendorSpecific
        };

        public static ExtendedKeyUsageCatalogItem MicrosoftServerGatedCrypto { get; } = new()
        {
            Code = "msSGC",
            Oid = KeyPurposeID.id_kp_msSGC.Id,
            DisplayName = "Microsoft Server Gated Crypto",
            Description = "Legacy Microsoft Server Gated Crypto EKU.",
            Category = ExtendedKeyUsageCategory.Deprecated,
            IsDeprecated = true
        };

        public static ExtendedKeyUsageCatalogItem NetscapeServerGatedCrypto { get; } = new()
        {
            Code = "nsSGC",
            Oid = KeyPurposeID.id_kp_nsSGC.Id,
            DisplayName = "Netscape Server Gated Crypto",
            Description = "Legacy Netscape Server Gated Crypto EKU.",
            Category = ExtendedKeyUsageCategory.Deprecated,
            IsDeprecated = true
        };

        public static ExtendedKeyUsageCatalogItem SecureShellClient { get; } = new()
        {
            Code = "secureShellClient",
            Oid = ExtendedKeyUsageObjectIdentifiers.SecureShellClient.Id,
            DisplayName = "Secure Shell Client",
            Description = "SSH client authentication.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem SecureShellServer { get; } = new()
        {
            Code = "secureShellServer",
            Oid = ExtendedKeyUsageObjectIdentifiers.SecureShellServer.Id,
            DisplayName = "Secure Shell Server",
            Description = "SSH server authentication.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem BgpsecRouter { get; } = new()
        {
            Code = "bgpsecRouter",
            Oid = ExtendedKeyUsageObjectIdentifiers.BgpsecRouter.Id,
            DisplayName = "BGPsec Router",
            Description = "BGPsec router certificate usage.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem DocumentSigning { get; } = new()
        {
            Code = "documentSigning",
            Oid = ExtendedKeyUsageObjectIdentifiers.DocumentSigning.Id,
            DisplayName = "Document Signing",
            Description = "Document signing EKU.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem Jwt { get; } = new()
        {
            Code = "jwt",
            Oid = ExtendedKeyUsageObjectIdentifiers.Jwt.Id,
            DisplayName = "JWT",
            Description = "JSON Web Token related key purpose.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem JsonWebSignature { get; } = new()
        {
            Code = "jws",
            Oid = ExtendedKeyUsageObjectIdentifiers.JsonWebSignature.Id,
            DisplayName = "JSON Web Signature",
            Description = "JSON Web Signature related key purpose.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem OAuthAccessTokenSigning { get; } = new()
        {
            Code = "oauthAccessTokenSigning",
            Oid = ExtendedKeyUsageObjectIdentifiers.OAuthAccessTokenSigning.Id,
            DisplayName = "OAuth Access Token Signing",
            Description = "OAuth access token signing.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static ExtendedKeyUsageCatalogItem MicrosoftEfs { get; } = new()
        {
            Code = "msEfs",
            Oid = ExtendedKeyUsageObjectIdentifiers.MicrosoftEfs.Id,
            DisplayName = "Microsoft Encrypting File System",
            Description = "Microsoft Encrypting File System EKU.",
            Category = ExtendedKeyUsageCategory.VendorSpecific
        };

        public static ExtendedKeyUsageCatalogItem MicrosoftEfsRecovery { get; } = new()
        {
            Code = "msEfsRecovery",
            Oid = ExtendedKeyUsageObjectIdentifiers.MicrosoftEfsRecovery.Id,
            DisplayName = "Microsoft EFS Recovery",
            Description = "Microsoft Encrypting File System recovery EKU.",
            Category = ExtendedKeyUsageCategory.VendorSpecific
        };

        public static ExtendedKeyUsageCatalogItem MicrosoftDocumentSigning { get; } = new()
        {
            Code = "msDocumentSigning",
            Oid = ExtendedKeyUsageObjectIdentifiers.MicrosoftDocumentSigning.Id,
            DisplayName = "Microsoft Document Signing",
            Description = "Microsoft document signing EKU.",
            Category = ExtendedKeyUsageCategory.VendorSpecific
        };

        public static ExtendedKeyUsageCatalogItem CtPrecertificateSigning { get; } = new()
        {
            Code = "ctPrecertificateSigning",
            Oid = ExtendedKeyUsageObjectIdentifiers.CtPrecertificateSigning.Id,
            DisplayName = "CT Precertificate Signing",
            Description = "Certificate Transparency precertificate signing EKU.",
            Category = ExtendedKeyUsageCategory.Extended
        };

        public static IReadOnlyList<ExtendedKeyUsageCatalogItem> CommonUsages { get; } =
        [
            ServerAuth,
            ClientAuth,
            CodeSigning,
            EmailProtection,
            TimeStamping,
            OcspSigning,
            DocumentSigning,
            MicrosoftSmartCardLogon
        ];

        public static IReadOnlyList<ExtendedKeyUsageCatalogItem> AllUsages { get; } =
        [
            AnyExtendedKeyUsage,

            ServerAuth,
            ClientAuth,
            CodeSigning,
            EmailProtection,
            TimeStamping,
            OcspSigning,

            IpsecEndSystem,
            IpsecTunnel,
            IpsecUser,
            Dvcs,
            SbgpCertAaServerAuth,
            ScvpResponder,
            EapOverPpp,
            EapOverLan,
            ScvpServer,
            ScvpClient,
            IpsecIke,
            CapwapAc,
            CapwapWtp,
            CmcCa,
            CmcRa,
            CmKga,
            MacAddress,
            PkinitAuthData,
            PkinitDhKeyData,
            PkinitRKeyData,
            PkinitClientAuth,
            PkinitKdc,

            SecureShellClient,
            SecureShellServer,
            BgpsecRouter,
            DocumentSigning,
            Jwt,
            JsonWebSignature,
            OAuthAccessTokenSigning,
            CtPrecertificateSigning,

            MicrosoftSmartCardLogon,
            MicrosoftEfs,
            MicrosoftEfsRecovery,
            MicrosoftDocumentSigning,

            MicrosoftServerGatedCrypto,
            NetscapeServerGatedCrypto
        ];

        public static IReadOnlyList<ExtendedKeyUsageCatalogItem> GetAvailable(
            bool includeExtendedUsages,
            bool includeDeprecatedUsages,
            bool includeVendorSpecificUsages)
        {
            IEnumerable<ExtendedKeyUsageCatalogItem> result = CommonUsages;

            if (includeExtendedUsages)
            {
                result = result.Concat(AllUsages.Where(usage =>
                    usage.Category == ExtendedKeyUsageCategory.Extended));
            }

            if (includeDeprecatedUsages)
            {
                result = result.Concat(AllUsages.Where(usage =>
                    usage.Category == ExtendedKeyUsageCategory.Deprecated));
            }

            if (includeVendorSpecificUsages)
            {
                result = result.Concat(AllUsages.Where(usage =>
                    usage.Category == ExtendedKeyUsageCategory.VendorSpecific));
            }

            return [.. result
                .GroupBy(usage => usage.Oid, StringComparer.Ordinal)
                .Select(group => group.First())
                .OrderBy(usage => usage.Category)
                .ThenBy(usage => usage.DisplayName, StringComparer.OrdinalIgnoreCase)];
        }

        public static ExtendedKeyUsageCatalogItem CreateCustom(string oid)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(oid);

            string normalizedOid = oid.Trim();

            return new ExtendedKeyUsageCatalogItem
            {
                Code = normalizedOid,
                Oid = normalizedOid,
                DisplayName = $"Custom OID: {normalizedOid}",
                Description = "Custom extended key usage OID.",
                Category = ExtendedKeyUsageCategory.Custom,
                IsCustom = true
            };
        }
    }
}