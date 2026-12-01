namespace PushRelay.Client;

/// <summary>The time source. Injected so that the pure core never reads a clock of its own.</summary>
public interface IClock
{
    /// <summary>The current time as Unix seconds (UTC).</summary>
    long UnixSeconds();
}

/// <summary>
/// The source of random bytes (envelope ids, content nonces, key generation, retry jitter). Injected so
/// that tests can pin every random value and count the calls.
/// </summary>
public interface IRandomSource
{
    /// <summary>
    /// Fills <paramref name="destination"/> with random bytes and returns how many bytes it wrote. A
    /// return value smaller than the length is a short read; the library treats it as an error and never
    /// uses a partly filled buffer.
    /// </summary>
    int GetBytes(Span<byte> destination);
}

/// <summary>Waits between attempts of the optional retry helper. Injected so that tests do not sleep.</summary>
public interface IDelay
{
    /// <summary>Completes after <paramref name="duration"/>, or throws when cancelled.</summary>
    Task DelayAsync(TimeSpan duration, CancellationToken cancellationToken);
}

/// <summary>
/// Sends the bytes of a <see cref="SignedEnvelope"/> to one relay instance. The only thing a transport
/// can send is a signed envelope, so the body that was signed is the body that is sent: there is no
/// overload that takes anything to serialise.
/// </summary>
public interface IRelayTransport
{
    /// <summary>
    /// The host the transport sends to, as it is written in the request (host name, with a port if one is
    /// part of it), in lower case and without the port when it is 443, the default of https (README
    /// section 6.1): <c>push.example.org</c>, <c>push.example.org:8443</c>. The envelope signature covers
    /// this value, so the signature binds an envelope to one relay instance. <see cref="RelayClient.Sign"/>
    /// refuses a host in any other form, because the relay would not verify it.
    /// </summary>
    string Host { get; }

    /// <summary>
    /// Sends <c>POST /v1/push</c> with the envelope's body, <c>Content-Type: application/json</c> and the
    /// <c>Relay-Signature</c> header, and returns the answer. Any answer is returned, whatever its status.
    /// </summary>
    /// <exception cref="RelayTransportException">No answer was received (connection, timeout, TLS).</exception>
    Task<TransportResponse> SendAsync(SignedEnvelope envelope, CancellationToken cancellationToken);
}

/// <summary>The raw answer of a relay instance.</summary>
/// <param name="Status">The HTTP status code.</param>
/// <param name="Body">At most the transport's response limit of the body bytes.</param>
/// <param name="BodyTruncated">The body was longer than the limit and has been cut off.</param>
public sealed record TransportResponse(int Status, ReadOnlyMemory<byte> Body, bool BodyTruncated = false);

/// <summary>A transport could not obtain an answer. Carries no request data.</summary>
public sealed class RelayTransportException : Exception
{
    /// <summary>Creates the exception.</summary>
    public RelayTransportException(string message, Exception? innerException = null)
        : base(message, innerException)
    {
    }
}
