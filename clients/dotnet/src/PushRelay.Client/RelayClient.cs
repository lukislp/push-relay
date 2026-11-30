using PushRelay.Client.Core;

namespace PushRelay.Client;

/// <summary>
/// Builds, signs and sends pushes for one server identity and one app through one relay instance.
/// </summary>
/// <remarks>
/// <para>
/// The client does not retry, store, log or know any app beyond the app id it is given. The three
/// <c>Create*</c> methods validate everything against the contract's limits and return an immutable
/// <see cref="PushRequest"/>; <see cref="Sign"/> turns it into the immutable <see cref="SignedEnvelope"/>
/// (the exact bytes); <see cref="SendAsync(SignedEnvelope, CancellationToken)"/> sends those bytes.
/// </para>
/// <para>
/// Thread safety: the client holds no mutable state, so it is thread-safe whenever the injected parts
/// (identity, transport, clock, random source) are. <see cref="Adapters.SystemRandomSource"/> and
/// <see cref="Adapters.SystemClock"/> are.
/// </para>
/// <para>
/// Randomness: <see cref="CreateAlert"/> draws 16 bytes for the envelope id, then 12 bytes for the content
/// nonce, each in one call of <see cref="IRandomSource.GetBytes"/>; the other creators draw the id only.
/// Signing and sending draw nothing.
/// </para>
/// </remarks>
public sealed class RelayClient
{
    private readonly ServerIdentity _identity;
    private readonly string _appId;
    private readonly IRelayTransport _transport;
    private readonly IClock _clock;
    private readonly IRandomSource _random;

    /// <summary>Creates a client.</summary>
    /// <param name="identity">The server's identity; it must stay alive as long as the client is used.</param>
    /// <param name="appId">The app id of the relay instance (1 to 63 characters of a-z 0-9 -).</param>
    /// <param name="transport">Sends the bytes; also names the host the signature is bound to.</param>
    /// <param name="clock">The source of <c>ts</c>.</param>
    /// <param name="random">The source of envelope ids and content nonces.</param>
    public RelayClient(ServerIdentity identity, string appId, IRelayTransport transport, IClock clock, IRandomSource random)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(appId);
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(clock);
        ArgumentNullException.ThrowIfNull(random);
        if (!Syntax.IsAppId(appId))
        {
            throw new ArgumentException("The app id is 1 to 63 characters of a-z 0-9 -, not starting with -.", nameof(appId));
        }

        _identity = identity;
        _appId = appId;
        _transport = transport;
        _clock = clock;
        _random = random;
    }

    /// <summary>Creates an alert: encrypts the content with the device's content key and builds the body.</summary>
    /// <param name="ticket">The device's ticket.</param>
    /// <param name="key">The device's content key.</param>
    /// <param name="content">The readable content (encrypted here; the relay never sees it).</param>
    /// <param name="delivery">Urgency, ttl and optional collapse value.</param>
    /// <param name="group">Optional opaque group value (<c>b64</c> of 1 to 32 bytes).</param>
    /// <exception cref="ArgumentException">A value is outside the contract's limits.</exception>
    public PushRequest CreateAlert(Ticket ticket, ContentKey key, AlertContent content, Delivery delivery, string? group = null)
    {
        ArgumentNullException.ThrowIfNull(ticket);
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(content);
        ArgumentNullException.ThrowIfNull(delivery);
        string id = NewId();
        string e = AlertContentCipher.Encrypt(key, _appId, id, content, _random);
        return PushRequest.ForAlert(ticket, key.KeyId, e, group, delivery, id);
    }

    /// <summary>Creates a background (silent) push.</summary>
    public PushRequest CreateBackground(Ticket ticket, Delivery delivery)
    {
        return PushRequest.ForBackground(ticket, delivery, NewId());
    }

    /// <summary>Creates a Live Activity push.</summary>
    public PushRequest CreateLiveActivity(Ticket ticket, LiveActivityPush push, Delivery delivery)
    {
        return PushRequest.ForLiveActivity(ticket, push, delivery, NewId());
    }

    /// <summary>
    /// Serialises the request into the fixed-order compact JSON and signs exactly those bytes. <c>ts</c> is
    /// the clock's time unless <paramref name="timestamp"/> is given (a retry after <c>clock_skew</c>).
    /// </summary>
    /// <exception cref="ArgumentException">The envelope is larger than 8192 bytes, or <c>stale_at</c>/<c>dismiss_at</c> are outside <c>[ts - 86400, ts + 2592000]</c>.</exception>
    public SignedEnvelope Sign(PushRequest request, long? timestamp = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        long ts = timestamp ?? _clock.UnixSeconds();
        if (ts is < 0 or > Limits.MaxSafeInteger)
        {
            throw new ArgumentOutOfRangeException(nameof(timestamp), "ts is a Unix time within 0 to 2^53.");
        }

        foreach (long? at in new[] { request.StaleAt, request.DismissAt })
        {
            if (at is { } t && (t < ts - Limits.StaleWindowPast || t > ts + Limits.StaleWindowFuture))
            {
                throw new ArgumentException("stale_at and dismiss_at lie within [ts - 86400, ts + 2592000].", nameof(request));
            }
        }

        string host = _transport.Host;
        if (!Syntax.IsHost(host))
        {
            throw new InvalidOperationException("The transport's host has an invalid syntax.");
        }

        if (!Syntax.IsCanonicalHost(host))
        {
            // The relay verifies against its configured host in lower case and without the default port
            // (README section 6.1); a signature over another spelling would never verify.
            throw new InvalidOperationException("The transport's host must be written in lower case and without the default https port 443 (for example push.example.org, push.example.org:8443).");
        }

        byte[] body = EnvelopeSerializer.Serialize(_appId, request, _identity.PublicKeyBase64Url, ts);
        byte[] signature = _identity.Sign(EnvelopeSerializer.SignatureInput(host, body));
        return new SignedEnvelope(host, body, Base64Url.Encode(signature), request.Type, request.Id, ts);
    }

    /// <summary>Signs with the clock's time and sends. The default send never retries.</summary>
    public Task<PushOutcome> SendAsync(PushRequest request, CancellationToken cancellationToken = default)
    {
        return SendAsync(Sign(request), cancellationToken);
    }

    /// <summary>
    /// Sends the signed bytes and interprets the answer by README section 7.3: HTTP 200 with a valid typed
    /// result, a 429 with a valid <c>rate_limited</c> body and a 503 with a valid <c>unavailable</c> body are
    /// that result (the body decides, never the <c>Retry-After</c> header); everything else, a 429 or 503
    /// with another body included, is <see cref="PushOutcome.NoAnswer"/>. Exceptions from
    /// the transport become <c>NoAnswer</c>; only cancellation by the caller is thrown.
    /// </summary>
    public async Task<PushOutcome> SendAsync(SignedEnvelope envelope, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        if (!string.Equals(envelope.Host, _transport.Host, StringComparison.Ordinal))
        {
            throw new ArgumentException("The envelope was signed for another host.", nameof(envelope));
        }

        TransportResponse response;
        try
        {
            response = await _transport.SendAsync(envelope, cancellationToken).ConfigureAwait(false);
        }
        catch (RelayTransportException)
        {
            return new PushOutcome.NoAnswer(NoAnswerCause.TransportFailure);
        }

        return Interpret(response);
    }

    internal static PushOutcome Interpret(TransportResponse response)
    {
        if (response.Status is >= 300 and < 400)
        {
            return new PushOutcome.NoAnswer(NoAnswerCause.Redirected, response.Status);
        }

        // README 7.3, rule 2: only a 429 and a 503 may carry a typed result; every other status is no answer.
        if (response.Status is not (200 or 429 or 503))
        {
            return new PushOutcome.NoAnswer(NoAnswerCause.HttpStatus, response.Status);
        }

        bool typedEdgeStatus = response.Status != 200;
        if (response.BodyTruncated || response.Body.Length > Limits.MaxResponseBytes)
        {
            return new PushOutcome.NoAnswer(typedEdgeStatus ? NoAnswerCause.HttpStatus : NoAnswerCause.ResponseTooLarge, response.Status);
        }

        if (!ResultParser.TryParse(response.Body.Span, out PushOutcome outcome))
        {
            return new PushOutcome.NoAnswer(typedEdgeStatus ? NoAnswerCause.HttpStatus : NoAnswerCause.InvalidResponse, response.Status);
        }

        // The body decides, never a header: a Retry-After header is not read at all, so it cannot override
        // the retry_after of the body. A 429 reads as rate_limited and a 503 as unavailable, nothing else.
        bool kindMatchesStatus = response.Status switch
        {
            429 => outcome is PushOutcome.RateLimited,
            503 => outcome is PushOutcome.Unavailable,
            _ => true,
        };
        return kindMatchesStatus ? outcome : new PushOutcome.NoAnswer(NoAnswerCause.HttpStatus, response.Status);
    }

    /// <summary>
    /// Sends the request and, when the relay answers <c>clock_skew</c>, sends it once more with <c>ts</c>
    /// corrected from the answer (README section 7, "Using relay_time"). This is the one correction the
    /// contract allows, and nothing else retries: the default <see cref="SendAsync(PushRequest, CancellationToken)"/>
    /// never does.
    /// </summary>
    /// <remarks>
    /// The second request has the same <c>id</c> and the same ciphertext and a new signature, with
    /// <c>ts = relay_time + the time waited</c> (local seconds between the answer and the signing). The
    /// correction is not stored: it applies to this one retry and to no other request. A
    /// <c>relay_time</c> more than 24 hours from the local clock is ignored: no retry, and the action is
    /// <see cref="ServerAction.DoNotRetryRelayTimeIgnored"/>. A second <c>clock_skew</c> is final.
    /// </remarks>
    /// <returns>The last answer, the action for it and the number of sends (1 or 2).</returns>
    public async Task<SendReport> SendWithClockCorrectionAsync(PushRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        PushOutcome first = await SendAsync(Sign(request), cancellationToken).ConfigureAwait(false);
        if (first is not PushOutcome.ClockSkew skew)
        {
            return new SendReport(first, ServerActions.For(first, request.Type), 1);
        }

        long answeredAt = _clock.UnixSeconds();
        if (!ClockCorrection.IsUsable(skew.RelayTime, answeredAt))
        {
            return new SendReport(first, new ServerAction.DoNotRetryRelayTimeIgnored(skew.RelayTime), 1);
        }

        long corrected = ClockCorrection.CorrectedTimestamp(skew.RelayTime, answeredAt, _clock.UnixSeconds());
        PushOutcome second = await SendAsync(Sign(request, corrected), cancellationToken).ConfigureAwait(false);
        return new SendReport(second, ServerActions.For(second, request.Type), 2);
    }

    private string NewId()
    {
        return Base64Url.Encode(_random.NextBytes(Limits.EnvelopeIdBytes));
    }
}
