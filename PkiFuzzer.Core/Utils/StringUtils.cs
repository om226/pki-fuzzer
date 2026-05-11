using System.Text;

namespace PkiFuzzer.Core.Utils
{
    public static class StringUtils
    {
        public static byte[] EncodeUniversalString(string value)
        {
            List<byte> bytes = [];

            foreach (Rune rune in value.EnumerateRunes())
            {
                uint scalar = (uint)rune.Value;

                bytes.Add((byte)(scalar >> 24));
                bytes.Add((byte)(scalar >> 16));
                bytes.Add((byte)(scalar >> 8));
                bytes.Add((byte)scalar);
            }

            return [.. bytes];
        }
    }
}
