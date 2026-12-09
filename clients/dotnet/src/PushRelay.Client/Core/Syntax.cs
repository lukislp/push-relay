namespace PushRelay.Client.Core;

/// <summary>The identifier syntaxes of README section 1, as plain character loops (no regular expressions).</summary>
internal static class Syntax
{
    public static bool IsAppId(string? s)
    {
        if (s is null || s.Length is < 1 or > 63 || s[0] == '-')
        {
            return false;
        }

        return s.All(c => c is (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-');
    }

    /// <summary>kid of a content key: 1 to 32 characters of A-Z a-z 0-9 _ -.</summary>
    public static bool IsContentKid(string? s)
    {
        return s is { Length: >= 1 and <= 32 } && s.All(IsB64Char);
    }

    /// <summary>A destination name (README section 9): 1 to 32 characters of a-z 0-9 -, starting with a letter.</summary>
    public static bool IsDestination(string? s)
    {
        return s is { Length: >= 1 and <= 32 }
            && s[0] is >= 'a' and <= 'z'
            && s.All(c => c is (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-');
    }

    public static bool IsB64Char(char c)
    {
        return c is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-' or '_';
    }

    /// <summary>Ticket: "t1." kid "." b64 part, at most 2048 characters. The ticket stays opaque to the library.</summary>
    public static bool IsTicket(string? s)
    {
        if (s is null || s.Length > Limits.MaxTicketChars || !s.StartsWith("t1.", StringComparison.Ordinal))
        {
            return false;
        }

        int second = s.IndexOf('.', 3);
        if (second < 4 || second - 3 > 16)
        {
            return false;
        }

        return s.Length > second + 1
            && s.Skip(3).Take(second - 3).All(IsB64Char)
            && s.Skip(second + 1).All(IsB64Char);
    }

    /// <summary>An opaque collapse or group value: strict b64 of 1 to 32 bytes.</summary>
    public static bool IsOpaque(string? s)
    {
        return Base64Url.TryDecode(s, out byte[] bytes) && bytes.Length is >= 1 and <= Limits.MaxCollapseBytes;
    }

    public static bool IsHex(string? s, int minBytes, int maxBytes)
    {
        return s is not null
            && s.Length % 2 == 0
            && s.Length / 2 >= minBytes
            && s.Length / 2 <= maxBytes
            && s.All(c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f') or (>= 'A' and <= 'F'));
    }

    public static bool IsAlertKey(string? s)
    {
        return s is { Length: >= 1 and <= 64 } && s.All(c => IsB64Char(c) || c == '.');
    }

    /// <summary>A host consists of letters, digits and . - : [ ] only (README section 6.1).</summary>
    public static bool IsHost(string? s)
    {
        return s is { Length: >= 1 and <= 255 }
            && s.All(c => c is (>= 'a' and <= 'z') or (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '.' or '-' or ':' or '[' or ']');
    }

    /// <summary>
    /// The form the relay verifies (README section 6.1): the characters of <see cref="IsHost"/>, in lower
    /// case, and without a port when the port is 443, the default of https. A port that is not the default
    /// stays part of the host.
    /// </summary>
    public static bool IsCanonicalHost(string? s)
    {
        return IsHost(s)
            && !s!.Any(c => c is >= 'A' and <= 'Z')
            && !s!.EndsWith(":" + Limits.DefaultHttpsPort.ToString(System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal)
            && !s!.EndsWith(':');
    }
}
