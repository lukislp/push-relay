using System.Buffers;
using System.Globalization;

namespace PushRelay.Client.Core;

/// <summary>
/// Deterministic serialisation of the envelope. Members are written in a FIXED order, at every level, in
/// alphabetical order of their names (the order of the contract's vectors; the contract text leaves the
/// order of the envelope open, see README of the client): app, body, delivery (collapse, ttl, urgency),
/// id, pub, ticket, ts, type, v. Compact, UTF-8, no byte order mark, integers as plain integers.
/// </summary>
internal static class EnvelopeSerializer
{
    public static byte[] Serialize(string appId, PushRequest request, string publicKeyBase64Url, long timestamp)
    {
        var w = new ArrayBufferWriter<byte>(1024);
        w.Ascii("{\"app\":").AsciiQuoted(appId);
        w.Ascii(",\"body\":");
        Append(w, request.BodyJson);
        w.Ascii(",\"delivery\":{");
        if (request.Delivery.Collapse is not null)
        {
            w.Ascii("\"collapse\":").AsciiQuoted(request.Delivery.Collapse).Ascii(",");
        }

        w.Ascii("\"ttl\":").Ascii(request.Delivery.TtlSeconds.ToString(CultureInfo.InvariantCulture));
        w.Ascii(",\"urgency\":").AsciiQuoted(WireNames.Of(request.Delivery.Urgency)).Ascii("}");
        w.Ascii(",\"id\":").AsciiQuoted(request.Id);
        w.Ascii(",\"pub\":").AsciiQuoted(publicKeyBase64Url);
        w.Ascii(",\"ticket\":").AsciiQuoted(request.Ticket.Value);
        w.Ascii(",\"ts\":").Ascii(timestamp.ToString(CultureInfo.InvariantCulture));
        w.Ascii(",\"type\":").AsciiQuoted(WireNames.Of(request.Type));
        w.Ascii(",\"v\":1}");

        if (w.WrittenCount > Limits.MaxEnvelopeBytes)
        {
            throw new ArgumentException("The envelope is larger than 8192 bytes.", nameof(request));
        }

        return w.WrittenSpan.ToArray();
    }

    /// <summary>The signed message: "relay.v1\n" || host || "\n" || exact body bytes (README section 6.1).</summary>
    public static byte[] SignatureInput(string host, ReadOnlySpan<byte> body)
    {
        byte[] prefix = System.Text.Encoding.ASCII.GetBytes("relay.v1\n" + host + "\n");
        var message = new byte[prefix.Length + body.Length];
        prefix.CopyTo(message, 0);
        body.CopyTo(message.AsSpan(prefix.Length));
        return message;
    }

    private static void Append(ArrayBufferWriter<byte> w, ReadOnlySpan<byte> bytes)
    {
        bytes.CopyTo(w.GetSpan(bytes.Length));
        w.Advance(bytes.Length);
    }
}
