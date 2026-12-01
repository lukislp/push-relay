namespace PushRelay.Client;

/// <summary>Limits of the optional retry helper.</summary>
public sealed class RetryOptions
{
    private readonly int _maxAttempts = 4;

    /// <summary>Total sends including the first (at least 1); default 4.</summary>
    public int MaxAttempts
    {
        get => _maxAttempts;
        init => _maxAttempts = value >= 1 ? value : throw new ArgumentOutOfRangeException(nameof(value), "At least one attempt.");
    }

    /// <summary>First backoff, doubled for every further retry; default 1 second.</summary>
    public TimeSpan BaseDelay { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>Largest single backoff; default 30 seconds.</summary>
    public TimeSpan MaxDelay { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>A <c>rate_limited</c> answer asking for more than this is not waited for; default 60 seconds.</summary>
    public TimeSpan MaxRetryAfter { get; init; } = TimeSpan.FromSeconds(60);
}
/// <summary>What the retry helper does after one answer. A closed set.</summary>
public abstract record RetryDecision
{
    private protected RetryDecision()
    {
    }

    /// <summary>Do not send again.</summary>
    public sealed record GiveUp : RetryDecision;

    /// <summary>
    /// Send again at once, with <c>ts</c> taken from the relay's time for this one retry (see <see cref="ClockCorrection"/>;
    /// the sender checks that the time is within 24 hours of its own clock first).
    /// </summary>
    /// <param name="RelayTime">The relay's clock, Unix seconds.</param>
    public sealed record RetryWithRelayTime(long RelayTime) : RetryDecision;

    /// <summary>Wait, then send again.</summary>
    /// <param name="Delay">How long to wait.</param>
    public sealed record RetryAfterDelay(TimeSpan Delay) : RetryDecision;
}

/// <summary>
/// The retry rules of README section 7.2 as one pure function: never retry <c>rejected</c>,
/// <c>ticket_invalid</c>, <c>ticket_expired</c>, <c>token_invalid</c>; <c>clock_skew</c> once; wait out
/// <c>rate_limited</c>; <c>unavailable</c> with <c>handed_off: false</c> with backoff; an alert whose
/// hand-off is uncertain (<c>handed_off: true</c>, no answer) never.
/// </summary>
public static class RetryPolicy
{
    /// <summary>Decides what to do after <paramref name="outcome"/>.</summary>
    /// <param name="outcome">The answer.</param>
    /// <param name="type">The push type.</param>
    /// <param name="attemptsMade">Sends so far, the one that produced <paramref name="outcome"/> included.</param>
    /// <param name="clockRetried">Whether the one allowed clock-skew retry has already been used.</param>
    /// <param name="options">The limits.</param>
    /// <param name="jitter">A number in [0, 1) that spreads the backoff (the delay is 50% to 100% of the computed one).</param>
    public static RetryDecision Decide(PushOutcome outcome, PushType type, int attemptsMade, bool clockRetried, RetryOptions options, double jitter)
    {
        ArgumentNullException.ThrowIfNull(outcome);
        ArgumentNullException.ThrowIfNull(options);
        if (attemptsMade >= options.MaxAttempts)
        {
            return new RetryDecision.GiveUp();
        }

        switch (outcome)
        {
            case PushOutcome.ClockSkew c:
                return clockRetried ? new RetryDecision.GiveUp() : new RetryDecision.RetryWithRelayTime(c.RelayTime);
            case PushOutcome.RateLimited l:
                return l.RetryAfterSeconds > options.MaxRetryAfter.TotalSeconds
                    ? new RetryDecision.GiveUp()
                    : new RetryDecision.RetryAfterDelay(TimeSpan.FromSeconds(l.RetryAfterSeconds));
            case PushOutcome.Unavailable { HandedOff: false }:
                return Backoff(attemptsMade, options, jitter);
            case PushOutcome.Unavailable { HandedOff: true }:
            case PushOutcome.NoAnswer:
                return type == PushType.Alert ? new RetryDecision.GiveUp() : Backoff(attemptsMade, options, jitter);
            default:
                return new RetryDecision.GiveUp();
        }
    }

    private static RetryDecision.RetryAfterDelay Backoff(int attemptsMade, RetryOptions options, double jitter)
    {
        double scale = Math.Pow(2, Math.Min(attemptsMade - 1, 20));
        double seconds = Math.Min(options.BaseDelay.TotalSeconds * scale, options.MaxDelay.TotalSeconds);
        double spread = 0.5 + (0.5 * Math.Clamp(jitter, 0, 1));
        return new RetryDecision.RetryAfterDelay(TimeSpan.FromSeconds(seconds * spread));
    }
}

/// <summary>The result of <see cref="RetryingSender.SendAsync"/>.</summary>
/// <param name="Outcome">The last answer.</param>
/// <param name="Action">The recommended server action for it.</param>
/// <param name="Attempts">How many times the push was sent.</param>
public sealed record SendReport(PushOutcome Outcome, ServerAction Action, int Attempts);

/// <summary>
/// The optional retry helper: it follows <see cref="RetryPolicy"/> and nothing more. Retries re-sign the
/// same <see cref="PushRequest"/> (same id, same ciphertext, a new <c>ts</c> and signature), so a retried
/// push is the same message to the provider and no content nonce is used twice. Jitter comes from the
/// random source given here (separate from the client's, so the nonce source's call count stays exact).
/// </summary>
public sealed class RetryingSender
{
    private readonly RelayClient _client;
    private readonly IClock _clock;
    private readonly IDelay _delay;
    private readonly IRandomSource _jitter;
    private readonly RetryOptions _options;

    /// <summary>Creates the helper.</summary>
    public RetryingSender(RelayClient client, IClock clock, IDelay delay, IRandomSource jitter, RetryOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(clock);
        ArgumentNullException.ThrowIfNull(delay);
        ArgumentNullException.ThrowIfNull(jitter);
        _client = client;
        _clock = clock;
        _delay = delay;
        _jitter = jitter;
        _options = options ?? new RetryOptions();
    }

    /// <summary>Sends the push, retrying as the contract allows, and reports the last answer and the action.</summary>
    public async Task<SendReport> SendAsync(PushRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        int attempts = 0;
        bool clockRetried = false;

        // The correction of README section 7 ("Using relay_time") belongs to exactly one retry: it is
        // kept here only until that retry is signed and never as an offset for later attempts.
        (long RelayTime, long LocalAtAnswer)? pendingCorrection = null;

        while (true)
        {
            attempts++;
            long timestamp = pendingCorrection is { } p
                ? ClockCorrection.CorrectedTimestamp(p.RelayTime, p.LocalAtAnswer, _clock.UnixSeconds())
                : _clock.UnixSeconds();
            pendingCorrection = null;
            SignedEnvelope envelope = _client.Sign(request, timestamp);
            PushOutcome outcome = await _client.SendAsync(envelope, cancellationToken).ConfigureAwait(false);

            RetryDecision decision = RetryPolicy.Decide(outcome, request.Type, attempts, clockRetried, _options, NextJitter());
            switch (decision)
            {
                case RetryDecision.RetryWithRelayTime r:
                    long answeredAt = _clock.UnixSeconds();
                    if (!ClockCorrection.IsUsable(r.RelayTime, answeredAt))
                    {
                        // More than 24 hours from the local clock: ignored, handled like rejected.
                        return new SendReport(outcome, new ServerAction.DoNotRetryRelayTimeIgnored(r.RelayTime), attempts);
                    }

                    clockRetried = true;
                    pendingCorrection = (r.RelayTime, answeredAt);
                    break;
                case RetryDecision.RetryAfterDelay d:
                    await _delay.DelayAsync(d.Delay, cancellationToken).ConfigureAwait(false);
                    break;
                default:
                    return new SendReport(outcome, ServerActions.For(outcome, request.Type), attempts);
            }
        }
    }

    private double NextJitter()
    {
        Span<byte> bytes = stackalloc byte[4];
        int written = _jitter.GetBytes(bytes);
        if (written != bytes.Length)
        {
            return 1.0; // a short read only costs the spread, never correctness
        }

        return BitConverter.ToUInt32(bytes) / 4294967296.0;
    }
}
