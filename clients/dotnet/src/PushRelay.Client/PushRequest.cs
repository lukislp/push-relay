using System.Buffers;
using System.Globalization;
using System.Text;
using PushRelay.Client.Core;

namespace PushRelay.Client;

/// <summary>
/// One push, fully described and validated but not yet signed: the type, the ticket, the delivery options,
/// the envelope id and the already built (and, for alerts, already encrypted) body. It is immutable.
/// Signing it (again) with another timestamp keeps the id and the ciphertext, so a retry is the same
/// message to the provider (same collapse value) and no nonce is ever used twice.
/// </summary>
public sealed class PushRequest
{
    private readonly byte[] _body;

    private PushRequest(PushType type, Ticket ticket, Delivery delivery, string id, byte[] body, long? staleAt, long? dismissAt)
    {
        Type = type;
        Ticket = ticket;
        Delivery = delivery;
        Id = id;
        _body = body;
        StaleAt = staleAt;
        DismissAt = dismissAt;
    }

    /// <summary>The push type.</summary>
    public PushType Type { get; }

    /// <summary>The envelope id (<c>b64</c> of 16 random bytes).</summary>
    public string Id { get; }

    internal Ticket Ticket { get; }

    internal Delivery Delivery { get; }

    internal ReadOnlySpan<byte> BodyJson => _body;

    internal long? StaleAt { get; }

    internal long? DismissAt { get; }

    /// <inheritdoc />
    public override string ToString() => $"PushRequest {{ Type = {WireNames.Of(Type)}, Id = {Id} }}";

    internal static PushRequest ForAlert(Ticket ticket, string kid, string e, string? group, Delivery delivery, string id)
    {
        Check(ticket, delivery, id);
        Require(Syntax.IsContentKid(kid), "The content key id has an invalid syntax.", nameof(kid));
        Require(
            Base64Url.TryDecode(e, out byte[] blob)
                && blob.Length >= Limits.NonceBytes + Limits.ContentBlock + Limits.TagBytes
                && blob.Length <= Limits.NonceBytes + (Limits.MaxContentBlocks * Limits.ContentBlock) + Limits.TagBytes
                && (blob.Length - Limits.NonceBytes - Limits.TagBytes) % Limits.ContentBlock == 0,
            "The encrypted content has the wrong shape (12 + n*256 + 16 bytes, n from 1 to 10).",
            nameof(e));
        Require(group is null || Syntax.IsOpaque(group), "group is b64 (no padding) of 1 to 32 bytes.", nameof(group));

        var w = new ArrayBufferWriter<byte>();
        w.Ascii("{\"e\":").AsciiQuoted(e);
        if (group is not null)
        {
            w.Ascii(",\"group\":").AsciiQuoted(group);
        }

        w.Ascii(",\"kid\":").AsciiQuoted(kid).Ascii("}");
        return new PushRequest(PushType.Alert, ticket, delivery, id, w.WrittenSpan.ToArray(), null, null);
    }

    internal static PushRequest ForBackground(Ticket ticket, Delivery delivery, string id)
    {
        Check(ticket, delivery, id);
        return new PushRequest(PushType.Background, ticket, delivery, id, "{}"u8.ToArray(), null, null);
    }

    internal static PushRequest ForLiveActivity(Ticket ticket, LiveActivityPush push, Delivery delivery, string id)
    {
        Check(ticket, delivery, id);
        ArgumentNullException.ThrowIfNull(push);
        Require(Syntax.IsHex(push.Token, 16, 128), "The Live Activity token is hex of 16 to 128 bytes.", nameof(push));
        Require(Enum.IsDefined(push.Event), "Unknown Live Activity event.", nameof(push));
        Require(
            (push.Event == LiveActivityEvent.Start) == (push.AttributesJson is not null),
            "attributes are present exactly when the event is start.",
            nameof(push));
        Require(IsSafe(push.StaleAt) && IsSafe(push.DismissAt), "stale_at and dismiss_at are Unix seconds within +-2^53.", nameof(push));

        var w = new ArrayBufferWriter<byte>();
        w.Ascii("{");
        if (push.Alert is { } alert)
        {
            Require(Syntax.IsAlertKey(alert.Key), "The alert key has an invalid syntax.", nameof(push));
            Require(alert.Args is not null && alert.Args.Count <= Limits.MaxAlertArgs, "An alert has at most 8 arguments.", nameof(push));
            w.Ascii("\"alert\":{\"args\":[");
            for (int i = 0; i < alert.Args!.Count; i++)
            {
                double a = alert.Args[i];
                Require(double.IsFinite(a), "Alert arguments are finite numbers.", nameof(push));
                w.Ascii(i == 0 ? string.Empty : ",").Ascii(a == 0 ? "0" : a.ToString("R", CultureInfo.InvariantCulture));
            }

            w.Ascii("],\"key\":").AsciiQuoted(alert.Key).Ascii("},");
        }

        if (push.AttributesJson is not null)
        {
            w.Ascii("\"attributes\":").EmbedJson(push.AttributesJson, "attributes").Ascii(",");
        }

        if (push.DismissAt is { } dismiss)
        {
            w.Ascii("\"dismiss_at\":").Ascii(dismiss.ToString(CultureInfo.InvariantCulture)).Ascii(",");
        }

        w.Ascii("\"event\":").AsciiQuoted(WireNames.Of(push.Event)).Ascii(",");
        if (push.StaleAt is { } stale)
        {
            w.Ascii("\"stale_at\":").Ascii(stale.ToString(CultureInfo.InvariantCulture)).Ascii(",");
        }

        w.Ascii("\"state\":").EmbedJson(push.StateJson, "state");
        w.Ascii(",\"token\":").AsciiQuoted(push.Token).Ascii("}");
        return new PushRequest(PushType.LiveActivity, ticket, delivery, id, w.WrittenSpan.ToArray(), push.StaleAt, push.DismissAt);
    }

    private static void Check(Ticket ticket, Delivery delivery, string id)
    {
        ArgumentNullException.ThrowIfNull(ticket);
        ArgumentNullException.ThrowIfNull(delivery);
        Require(Base64Url.TryDecodeExact(id, Limits.EnvelopeIdBytes, out _), "The envelope id is b64 of 16 bytes.", nameof(id));
    }

    private static bool IsSafe(long? value) => value is null or (>= -Limits.MaxSafeInteger and <= Limits.MaxSafeInteger);

    private static void Require(bool condition, string message, string parameter)
    {
        if (!condition)
        {
            throw new ArgumentException(message, parameter);
        }
    }
}

internal static class BufferWriterExtensions
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public static ArrayBufferWriter<byte> Ascii(this ArrayBufferWriter<byte> w, string text)
    {
        foreach (char c in text)
        {
            if (c > 0x7E)
            {
                throw new InvalidOperationException("Internal: non-ASCII text in a fixed part of the envelope.");
            }

            w.GetSpan(1)[0] = (byte)c;
            w.Advance(1);
        }

        return w;
    }

    /// <summary>Writes a quoted string that needs no escaping. Values reach here only after their syntax check.</summary>
    public static ArrayBufferWriter<byte> AsciiQuoted(this ArrayBufferWriter<byte> w, string text)
    {
        if (text.Any(c => c is < ' ' or > '~' or '"' or '\\'))
        {
            throw new InvalidOperationException("Internal: a value that needs escaping passed the syntax checks.");
        }

        return w.Ascii("\"").Ascii(text).Ascii("\"");
    }

    public static ArrayBufferWriter<byte> EmbedJson(this ArrayBufferWriter<byte> w, string json, string name)
    {
        ArgumentNullException.ThrowIfNull(json);
        byte[] utf8;
        try
        {
            utf8 = StrictUtf8.GetBytes(json);
        }
        catch (EncoderFallbackException)
        {
            throw new ArgumentException($"{name} is not valid Unicode.", name);
        }

        ScanStatus status = JsonScanner.Scan(utf8, Limits.MaxEmbeddedJsonDepth, allowNull: false, w);
        if (status != ScanStatus.Ok)
        {
            throw new ArgumentException(
                $"{name} must be one JSON object without duplicate keys, null values, bad numbers or nesting that takes the envelope past {Limits.MaxJsonLevel} levels, that is more than {Limits.MaxEmbeddedJsonDepth} levels inside it ({status}).",
                name);
        }

        return w;
    }
}
