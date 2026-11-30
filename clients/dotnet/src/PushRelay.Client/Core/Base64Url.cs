namespace PushRelay.Client.Core;

/// <summary>
/// base64url (RFC 4648 section 5) without padding, strict as the contract demands (README section 1): no
/// <c>=</c>, <c>+</c>, <c>/</c>, white space or line breaks, and non-zero trailing bits are refused, so one
/// byte sequence has exactly one spelling.
/// </summary>
internal static class Base64Url
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    public static string Encode(ReadOnlySpan<byte> data)
    {
        return Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    public static bool TryDecode(string? text, out byte[] bytes)
    {
        bytes = [];
        if (text is null || text.Length == 0 || text.Length % 4 == 1)
        {
            return false;
        }

        foreach (char c in text)
        {
            if (c >= 128 || Alphabet.IndexOf(c, StringComparison.Ordinal) < 0)
            {
                return false;
            }
        }

        // Unused trailing bits must be zero: 4 bits after two characters, 2 bits after three.
        int last = Alphabet.IndexOf(text[^1], StringComparison.Ordinal);
        int unusedMask = (text.Length % 4) switch { 2 => 0x0F, 3 => 0x03, _ => 0 };
        if ((last & unusedMask) != 0)
        {
            return false;
        }

        string standard = text.Replace('-', '+').Replace('_', '/');
        standard = standard.PadRight(standard.Length + ((4 - (standard.Length % 4)) % 4), '=');
        bytes = Convert.FromBase64String(standard);
        return true;
    }

    public static bool TryDecodeExact(string? text, int length, out byte[] bytes)
    {
        return TryDecode(text, out bytes) && bytes.Length == length;
    }
}
