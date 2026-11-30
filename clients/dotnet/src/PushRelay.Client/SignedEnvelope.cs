using System.Diagnostics;

namespace PushRelay.Client;

/// <summary>
/// A signed envelope: the exact bytes that were signed and the signature header value, nothing else.
/// There is no object model to re-serialise: transports send <see cref="Body"/> as it is, so the bytes
/// that go on the wire are the bytes the signature covers (README section 6.1).
/// </summary>
/// <remarks>Immutable. The body contains the ticket; <see cref="ToString"/> shows only the type and the id.</remarks>
[DebuggerDisplay("SignedEnvelope {Type} {Id,nq} (body redacted)")]
public sealed class SignedEnvelope
{
    [DebuggerBrowsable(DebuggerBrowsableState.Never)]
    private readonly byte[] _body;

    internal SignedEnvelope(string host, byte[] body, string signature, PushType type, string id, long timestamp)
    {
        Host = host;
        _body = body;
        Signature = signature;
        Type = type;
        Id = id;
        Timestamp = timestamp;
    }

    /// <summary>The host the signature is bound to (what the transport must send to).</summary>
    public string Host { get; }

    /// <summary>The exact body bytes: compact UTF-8 JSON, at most 8192 bytes. Send them unchanged.</summary>
    public ReadOnlyMemory<byte> Body => _body;

    /// <summary>The value of the <c>Relay-Signature</c> header: <c>b64</c> of the 64-byte signature.</summary>
    public string Signature { get; }

    /// <summary>The push type.</summary>
    public PushType Type { get; }

    /// <summary>The envelope id.</summary>
    public string Id { get; }

    /// <summary>The <c>ts</c> that was signed (Unix seconds).</summary>
    public long Timestamp { get; }

    /// <inheritdoc />
    public override string ToString() => $"SignedEnvelope {{ Type = {Type}, Id = {Id} }}";
}
