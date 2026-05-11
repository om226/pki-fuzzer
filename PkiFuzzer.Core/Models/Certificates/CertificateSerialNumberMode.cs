namespace PkiFuzzer.Core.Models.Certificates
{
    public enum CertificateSerialNumberMode
    {
        Random = 0,
        RandomWithLength = 1,
        CustomHex = 2,
        CustomDecimal = 3
    }
}
