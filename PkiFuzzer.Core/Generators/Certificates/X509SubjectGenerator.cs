using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X500;
using Org.BouncyCastle.Asn1.X509;
using PkiFuzzer.Core.Interfaces.Certificates;
using PkiFuzzer.Core.Models.Certificates;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace PkiFuzzer.Core.Generators.Certificates
{
    public partial class X509SubjectGenerator : IX509SubjectGenerator
    {
        public X509Name ConstructSubject(CertificateSubjectOptions subjectOptions)
        {
            return subjectOptions.Mode switch
            {
                SubjectMode.EmptySubject => CreateEmptySubject(),
                SubjectMode.Normal => CreateSubject(subjectOptions.Fields),
                _ => throw new NotSupportedException($"Unsupported subject mode: {subjectOptions.Mode}"),
            };
        }

        private X509Name CreateSubject(List<SubjectFieldEntry> fields)
        {
            if (fields.Count == 0)
            {
                return CreateEmptySubject();
            }

            Asn1EncodableVector rdnVector = [];

            foreach (SubjectFieldEntry field in fields)
            {
                AddField(rdnVector, field);
            }

            return X509Name.GetInstance(new DerSequence(rdnVector));
        }

        private static void AddField(Asn1EncodableVector rdnVector, SubjectFieldEntry field)
        {
            ArgumentNullException.ThrowIfNull(field);

            if (string.IsNullOrWhiteSpace(field.Oid))
            {
                throw new ArgumentException("Subject field OID must be provided.", nameof(field));
            }

            DerObjectIdentifier oid = new(field.Oid);

            if (field.Values.Count == 1 ||
                field.MultipleValueMode == SubjectMultipleValueMode.MultipleFieldInstances)
            {
                AddAsMultipleFieldInstances(rdnVector, oid, field);
                return;
            }

            AddAsMultiValuedRdn(rdnVector, oid, field);
        }

        private static void AddAsMultipleFieldInstances(Asn1EncodableVector rdnVector,
                                                        DerObjectIdentifier oid,
                                                        SubjectFieldEntry field)
        {
            if (field.Values == null || field.Values.Count == 0)
            {
                AttributeTypeAndValue attribute = CreateAttribute(
                    oid,
                    field.Encoding,
                    null);

                rdnVector.Add(new Rdn(attribute));
            }
            else
            {
                foreach (string value in field.Values)
                {
                    AttributeTypeAndValue attribute = CreateAttribute(
                        oid,
                        field.Encoding,
                        value);

                    rdnVector.Add(new Rdn(attribute));
                }
            }
        }

        private static void AddAsMultiValuedRdn(Asn1EncodableVector rdnVector,
                                                DerObjectIdentifier oid,
                                                SubjectFieldEntry field)
        {
            AttributeTypeAndValue[] attributes =
            [
                .. field.Values.Select(value => CreateAttribute(
                    oid,
                    field.Encoding,
                    value))
            ];

            rdnVector.Add(new Rdn(attributes));
        }

        private static AttributeTypeAndValue CreateAttribute(DerObjectIdentifier oid,
                                                             SubjectFieldEncoding encoding,
                                                             string? value)
        {
            string normalizedValue = DecodeUnicodeEscapes(value ?? string.Empty);

            return new AttributeTypeAndValue(
                oid,
                EncodeValue(oid, encoding, normalizedValue));
        }

        private static Asn1Object EncodeValue(DerObjectIdentifier oid,
                                                 SubjectFieldEncoding encoding,
                                                 string value)
        {
            return encoding switch
            {
                SubjectFieldEncoding.Default =>
                    new X509DefaultEntryConverter().GetConvertedValue(oid, value),

                SubjectFieldEncoding.Utf8String =>
                    new DerUtf8String(value),

                SubjectFieldEncoding.PrintableString =>
                    new DerPrintableString(value),

                SubjectFieldEncoding.Ia5String =>
                    new DerIA5String(value),

                SubjectFieldEncoding.BmpString =>
                    new DerBmpString(value),

                SubjectFieldEncoding.TeletexString =>
                    new DerT61String(value),

                SubjectFieldEncoding.UniversalString =>
                    new DerUniversalString(EncodeUniversalString(value)),

                _ => throw new NotSupportedException($"Unsupported subject field encoding: {encoding}")
            };
        }

        private static string DecodeUnicodeEscapes(string value)
        {
            if (string.IsNullOrEmpty(value) ||
                !value.Contains("U+", StringComparison.Ordinal))
            {
                return value;
            }

            return UnicodeEscapePatternRegex().Replace(value, match =>
                {
                    string hexValue = match.Groups[1].Value;

                    if (!int.TryParse(
                            hexValue,
                            NumberStyles.HexNumber,
                            CultureInfo.InvariantCulture,
                            out int codePoint))
                    {
                        return match.Value;
                    }

                    try
                    {
                        return char.ConvertFromUtf32(codePoint);
                    }
                    catch
                    {
                        return match.Value;
                    }
                });
        }

        private static byte[] EncodeUniversalString(string value)
        {
            List<byte> result = [];

            foreach (Rune rune in value.EnumerateRunes())
            {
                uint codePoint = (uint)rune.Value;

                result.Add((byte)((codePoint >> 24) & 0xFF));
                result.Add((byte)((codePoint >> 16) & 0xFF));
                result.Add((byte)((codePoint >> 8) & 0xFF));
                result.Add((byte)(codePoint & 0xFF));
            }

            return [.. result];
        }

        public X509Name CreateEmptySubject()
        {
            Asn1Sequence asn1Sequence = new DerSequence();

            return X509Name.GetInstance(asn1Sequence);
        }

        [GeneratedRegex(@"U\+([0-9A-Fa-f]{4,6});")]
        private static partial Regex UnicodeEscapePatternRegex();
    }
}
