namespace PkiFuzzer.Core.Models.KeyFuzzing
{
    public sealed class MalformedKeyEncodingOptions
    {
        public bool Enabled { get; set; }

        public MalformedKeyEncodingTargets Targets { get; set; } =
            MalformedKeyEncodingTargets.PublicKeyPem;

        public MalformedSubjectPublicKeyInfoMode SubjectPublicKeyInfoMode { get; set; } =
            MalformedSubjectPublicKeyInfoMode.None;
    }
}
