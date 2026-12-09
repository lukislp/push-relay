using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PushRelay.Client.Core;

namespace PushRelay.Client;

/// <summary>
/// End-to-end encryption of alert content (README section 9): AES-256-GCM, a random 96-bit nonce that is
/// fresh for every message, additional authenticated data <c>app_id 0x00 type 0x00 kid</c>, and a compact
/// JSON plaintext padded with trailing spaces to the next multiple of 256 bytes (at most 2560).
/// </summary>
/// <remarks>
/// The plaintext JSON has the members <c>body</c>, <c>dest</c> (only when the content has a destination),
/// <c>id</c> and <c>title</c> in that (alphabetical) order, the order of the contract's vectors. Strings are escaped minimally (quote, backslash, control
/// characters); other characters, including non-ASCII, are written as UTF-8. The library wipes its own
/// plaintext and key buffers; .NET strings cannot be wiped.
/// </remarks>
public static class AlertContentCipher
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>
    /// Encrypts <paramref name="content"/> for one envelope and returns <c>e</c>
    /// (<c>b64(nonce || ciphertext || tag)</c>). Takes exactly 12 bytes from <paramref name="random"/>, once.
    /// </summary>
    /// <param name="key">The device's content key; its <see cref="ContentKey.KeyId"/> is bound into the AAD.</param>
    /// <param name="appId">The app id of the relay instance.</param>
    /// <param name="envelopeId">The <c>id</c> of the envelope the content travels in (22 characters).</param>
    /// <param name="content">The readable content.</param>
    /// <param name="random">The source of the nonce.</param>
    /// <exception cref="ArgumentException">An argument is outside the contract (for example a plaintext over 2560 bytes).</exception>
    public static string Encrypt(ContentKey key, string appId, string envelopeId, AlertContent content, IRandomSource random)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(content);
        ArgumentNullException.ThrowIfNull(random);
        Require(Syntax.IsAppId(appId), "The app id has an invalid syntax.", nameof(appId));
        Require(Base64Url.TryDecodeExact(envelopeId, Limits.EnvelopeIdBytes, out _), "The envelope id is b64 of 16 bytes.", nameof(envelopeId));

        byte[] plaintext = BuildPlaintext(content, envelopeId);
        try
        {
            Require(plaintext.Length <= Limits.MaxPaddedContentBytes, "The content is too long: the padded plaintext is at most 2560 bytes.", nameof(content));

            // The one and only draw of randomness for this message.
            byte[] nonce = random.NextBytes(Limits.NonceBytes);
            return EncryptWithNonce(key, appId, PushType.Alert, plaintext, nonce);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>
    /// Authenticates and decrypts <paramref name="e"/>, then parses the padded text as JSON. Returns
    /// <see langword="null"/> when anything fails (shape, authentication, JSON, the plaintext layout of
    /// README section 9); it never says which.
    /// </summary>
    public static DecryptedAlert? TryDecrypt(ContentKey key, string appId, PushType type, string e)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(appId);
        if (!Base64Url.TryDecode(e, out byte[] blob) || blob.Length < Limits.NonceBytes + Limits.TagBytes + 1)
        {
            return null;
        }

        byte[] plaintext = new byte[blob.Length - Limits.NonceBytes - Limits.TagBytes];
        try
        {
            using var gcm = new AesGcm(key.KeyBytes, Limits.TagBytes);
            gcm.Decrypt(
                blob.AsSpan(0, Limits.NonceBytes),
                blob.AsSpan(Limits.NonceBytes, plaintext.Length),
                blob.AsSpan(blob.Length - Limits.TagBytes, Limits.TagBytes),
                plaintext,
                Aad(appId, type, key.KeyId));
            return ParsePlaintext(plaintext);
        }
        catch (CryptographicException)
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>The compact plaintext (without padding) for an alert; exposed to the tests of the library.</summary>
    internal static byte[] BuildPlaintext(AlertContent content, string envelopeId)
    {
        // Ascending order of the member names: body, dest (only when there is one), id, title. A destination
        // is of the syntax of README section 9 (checked by AlertContent), so it needs no escaping.
        string dest = content.Destination is null ? string.Empty : ",\"dest\":\"" + content.Destination + "\"";
        string json = "{\"body\":" + Quote(content.Body) + dest + ",\"id\":\"" + envelopeId + "\",\"title\":" + Quote(content.Title) + "}";
        try
        {
            return StrictUtf8.GetBytes(json);
        }
        catch (EncoderFallbackException)
        {
            throw new ArgumentException("The text is not valid Unicode (unpaired surrogate).", nameof(content));
        }
    }

    /// <summary>Pads, encrypts and encodes with a given nonce. Internal: only the vectors fix a nonce.</summary>
    internal static string EncryptWithNonce(ContentKey key, string appId, PushType type, ReadOnlySpan<byte> compactPlaintext, ReadOnlySpan<byte> nonce)
    {
        if (compactPlaintext.Length is 0 or > Limits.MaxPaddedContentBytes)
        {
            throw new ArgumentException("The content is too long: the padded plaintext is at most 2560 bytes.", nameof(compactPlaintext));
        }

        if (nonce.Length != Limits.NonceBytes)
        {
            throw new ArgumentException("A nonce is 12 bytes.", nameof(nonce));
        }

        int padded = (compactPlaintext.Length + Limits.ContentBlock - 1) / Limits.ContentBlock * Limits.ContentBlock;
        var buffer = new byte[padded];
        compactPlaintext.CopyTo(buffer);
        buffer.AsSpan(compactPlaintext.Length).Fill(0x20);

        var output = new byte[Limits.NonceBytes + padded + Limits.TagBytes];
        try
        {
            nonce.CopyTo(output);
            using var gcm = new AesGcm(key.KeyBytes, Limits.TagBytes);
            gcm.Encrypt(
                nonce,
                buffer,
                output.AsSpan(Limits.NonceBytes, padded),
                output.AsSpan(Limits.NonceBytes + padded, Limits.TagBytes),
                Aad(appId, type, key.KeyId));
            return Base64Url.Encode(output);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    internal static byte[] Aad(string appId, PushType type, string kid)
    {
        return Encoding.UTF8.GetBytes(appId + "\0" + WireNames.Of(type) + "\0" + kid);
    }

    private static DecryptedAlert? ParsePlaintext(byte[] padded)
    {
        // Authenticated first (done), parsed second. Trailing spaces are insignificant JSON whitespace.
        if (JsonScanner.Scan(padded, Limits.MaxJsonLevel, allowNull: false) != ScanStatus.Ok)
        {
            return null;
        }

        using JsonDocument doc = JsonDocument.Parse(padded);
        JsonElement root = doc.RootElement;
        // The plaintext layout of README section 9: title and body are optional strings, at least one is
        // present; id is required and has the syntax of an envelope id; dest is optional (see below);
        // every other member is ignored.
        if (root.ValueKind != JsonValueKind.Object
            || !TryText(root, "title", out string? title)
            || !TryText(root, "body", out string? body)
            || !TryText(root, "id", out string? id))
        {
            return null;
        }

        if (id is null || !Base64Url.TryDecodeExact(id, Limits.EnvelopeIdBytes, out _) || (title is null && body is null))
        {
            return null;
        }

        // dest is optional and forgiving: a value of the wrong type or format is ignored, never a refusal.
        string? destination = null;
        if (root.TryGetProperty("dest", out JsonElement dest)
            && dest.ValueKind == JsonValueKind.String
            && dest.GetString() is { } name
            && Syntax.IsDestination(name))
        {
            destination = name;
        }

        return new DecryptedAlert(title, body, id, destination);
    }

    private static bool TryText(JsonElement root, string name, out string? value)
    {
        value = null;
        if (!root.TryGetProperty(name, out JsonElement element))
        {
            return true;
        }

        if (element.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        value = element.GetString();
        return true;
    }

    private static string Quote(string value)
    {
        var sb = new StringBuilder(value.Length + 2);
        sb.Append('"');
        foreach (char c in value)
        {
            switch (c)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\b': sb.Append("\\b"); break;
                case '\f': sb.Append("\\f"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                case < ' ':
                    sb.Append("\\u").Append(((int)c).ToString("x4", System.Globalization.CultureInfo.InvariantCulture));
                    break;
                default: sb.Append(c); break;
            }
        }

        return sb.Append('"').ToString();
    }

    private static void Require(bool condition, string message, string parameter)
    {
        if (!condition)
        {
            throw new ArgumentException(message, parameter);
        }
    }
}
