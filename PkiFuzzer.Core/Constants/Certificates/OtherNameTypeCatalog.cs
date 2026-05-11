using PkiFuzzer.Core.Constants.Oid;
using PkiFuzzer.Core.Models.Certificates.Extensions;

namespace PkiFuzzer.Core.Constants.Certificates
{
    public static class OtherNameTypeCatalog
    {
        public static OtherNameTypeCatalogItem MicrosoftUserPrincipalName { get; } = new()
        {
            Code = "microsoftUserPrincipalName",
            Oid = SubjectAlternativeNameObjectIdentifiers.MicrosoftUserPrincipalName.Id,
            DisplayName = "Microsoft User Principal Name",
            Description = "Microsoft UPN otherName. Commonly used for smart card logon.",
            IsMicrosoftSpecific = true
        };

        public static OtherNameTypeCatalogItem PermanentIdentifier { get; } = new()
        {
            Code = "permanentIdentifier",
            Oid = SubjectAlternativeNameObjectIdentifiers.PermanentIdentifier.Id,
            DisplayName = "Permanent Identifier",
            Description = "PKIX permanent identifier otherName.",
            IsPkixStandard = true
        };

        public static OtherNameTypeCatalogItem HardwareModuleName { get; } = new()
        {
            Code = "hardwareModuleName",
            Oid = SubjectAlternativeNameObjectIdentifiers.HardwareModuleName.Id,
            DisplayName = "Hardware Module Name",
            Description = "PKIX hardware module name otherName.",
            IsPkixStandard = true
        };

        public static OtherNameTypeCatalogItem XmppAddress { get; } = new()
        {
            Code = "xmppAddress",
            Oid = SubjectAlternativeNameObjectIdentifiers.XmppAddress.Id,
            DisplayName = "XMPP Address",
            Description = "PKIX XMPP address otherName.",
            IsPkixStandard = true
        };

        public static OtherNameTypeCatalogItem Sim { get; } = new()
        {
            Code = "sim",
            Oid = SubjectAlternativeNameObjectIdentifiers.Sim.Id,
            DisplayName = "SIM",
            Description = "PKIX SIM otherName.",
            IsPkixStandard = true
        };

        public static OtherNameTypeCatalogItem DnsSrv { get; } = new()
        {
            Code = "dnsSrv",
            Oid = SubjectAlternativeNameObjectIdentifiers.DnsSrv.Id,
            DisplayName = "DNS SRV",
            Description = "PKIX DNS SRV otherName.",
            IsPkixStandard = true
        };

        public static OtherNameTypeCatalogItem NaiRealm { get; } = new()
        {
            Code = "naiRealm",
            Oid = SubjectAlternativeNameObjectIdentifiers.NaiRealm.Id,
            DisplayName = "NAI Realm",
            Description = "PKIX NAI realm otherName.",
            IsPkixStandard = true
        };

        public static OtherNameTypeCatalogItem SmtpUtf8Mailbox { get; } = new()
        {
            Code = "smtpUtf8Mailbox",
            Oid = SubjectAlternativeNameObjectIdentifiers.SmtpUtf8Mailbox.Id,
            DisplayName = "SMTP UTF8 Mailbox",
            Description = "PKIX SMTP UTF8 mailbox otherName.",
            IsPkixStandard = true
        };

        public static OtherNameTypeCatalogItem AcpNodeName { get; } = new()
        {
            Code = "acpNodeName",
            Oid = SubjectAlternativeNameObjectIdentifiers.AcpNodeName.Id,
            DisplayName = "ACP Node Name",
            Description = "PKIX ACP node name otherName.",
            IsPkixStandard = true
        };

        public static OtherNameTypeCatalogItem BundleEid { get; } = new()
        {
            Code = "bundleEid",
            Oid = SubjectAlternativeNameObjectIdentifiers.BundleEid.Id,
            DisplayName = "Bundle EID",
            Description = "PKIX bundle endpoint identifier otherName.",
            IsPkixStandard = true
        };

        public static OtherNameTypeCatalogItem MacAddress { get; } = new()
        {
            Code = "macAddress",
            Oid = SubjectAlternativeNameObjectIdentifiers.MacAddress.Id,
            DisplayName = "MAC Address",
            Description = "PKIX MAC address otherName.",
            IsPkixStandard = true
        };

        public static IReadOnlyList<OtherNameTypeCatalogItem> All { get; } =
        [
            MicrosoftUserPrincipalName,

            PermanentIdentifier,
            HardwareModuleName,
            XmppAddress,
            Sim,
            DnsSrv,
            NaiRealm,
            SmtpUtf8Mailbox,
            AcpNodeName,
            BundleEid,
            MacAddress
        ];

        public static OtherNameTypeCatalogItem CreateCustom(string oid)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(oid);

            string normalizedOid = oid.Trim();

            return new OtherNameTypeCatalogItem
            {
                Code = normalizedOid,
                Oid = normalizedOid,
                DisplayName = $"Custom OID: {normalizedOid}",
                Description = "Custom otherName type OID.",
                IsCustom = true
            };
        }
    }
}
