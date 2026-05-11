using Org.BouncyCastle.Asn1;

namespace PkiFuzzer.Core.Constants.Oid
{
    public static class SubjectAlternativeNameObjectIdentifiers
    {
        /// <summary>
        /// Microsoft User Principal Name otherName.
        /// OID: 1.3.6.1.4.1.311.20.2.3
        /// Encoding: UTF8String.
        /// </summary>
        public static readonly DerObjectIdentifier MicrosoftUserPrincipalName =
            new("1.3.6.1.4.1.311.20.2.3");

        /// <summary>
        /// PKIX permanent identifier otherName.
        /// OID: 1.3.6.1.5.5.7.8.3
        /// </summary>
        public static readonly DerObjectIdentifier PermanentIdentifier =
            new("1.3.6.1.5.5.7.8.3");

        /// <summary>
        /// PKIX hardware module name otherName.
        /// OID: 1.3.6.1.5.5.7.8.4
        /// </summary>
        public static readonly DerObjectIdentifier HardwareModuleName =
            new("1.3.6.1.5.5.7.8.4");

        /// <summary>
        /// PKIX XMPP address otherName.
        /// OID: 1.3.6.1.5.5.7.8.5
        /// </summary>
        public static readonly DerObjectIdentifier XmppAddress =
            new("1.3.6.1.5.5.7.8.5");

        /// <summary>
        /// PKIX SIM otherName.
        /// OID: 1.3.6.1.5.5.7.8.6
        /// </summary>
        public static readonly DerObjectIdentifier Sim =
            new("1.3.6.1.5.5.7.8.6");

        /// <summary>
        /// PKIX DNS SRV otherName.
        /// OID: 1.3.6.1.5.5.7.8.7
        /// </summary>
        public static readonly DerObjectIdentifier DnsSrv =
            new("1.3.6.1.5.5.7.8.7");

        /// <summary>
        /// PKIX NAI realm otherName.
        /// OID: 1.3.6.1.5.5.7.8.8
        /// </summary>
        public static readonly DerObjectIdentifier NaiRealm =
            new("1.3.6.1.5.5.7.8.8");

        /// <summary>
        /// PKIX SMTP UTF8 mailbox otherName.
        /// OID: 1.3.6.1.5.5.7.8.9
        /// </summary>
        public static readonly DerObjectIdentifier SmtpUtf8Mailbox =
            new("1.3.6.1.5.5.7.8.9");

        /// <summary>
        /// PKIX ACP node name otherName.
        /// OID: 1.3.6.1.5.5.7.8.10
        /// </summary>
        public static readonly DerObjectIdentifier AcpNodeName =
            new("1.3.6.1.5.5.7.8.10");

        /// <summary>
        /// PKIX bundle EID otherName.
        /// OID: 1.3.6.1.5.5.7.8.11
        /// </summary>
        public static readonly DerObjectIdentifier BundleEid =
            new("1.3.6.1.5.5.7.8.11");

        /// <summary>
        /// PKIX MAC address otherName.
        /// OID: 1.3.6.1.5.5.7.8.12
        /// </summary>
        public static readonly DerObjectIdentifier MacAddress =
            new("1.3.6.1.5.5.7.8.12");
    }
}
