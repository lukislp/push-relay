namespace PushRelay.Client;

/// <summary>
/// The fixed vocabulary of <c>reason</c> (README section 7.1). The last four are the reasons of a
/// registration; the relay does not give them to a push, but section 7.3 has a client read a
/// <c>rejected</c> with any reason of the table, and one outside the table is no answer.
/// </summary>
public enum RejectReason
{
#pragma warning disable CS1591 // Members are the wire names of README section 7.1.
    TooLarge,
    Malformed,
    DuplicateKey,
    UnknownField,
    BadPublicKey,
    BadSignature,
    UnsupportedVersion,
    AppMismatch,
    TypeNotAllowed,
    UrgencyNotAllowed,
    BadId,
    BadDelivery,
    BadBody,
    BadState,
    EventNotAllowed,
    BadPlatform,
    BadEnvironment,
    BadToken,
    BadServerId,
    BadTicket,
    BadChallenge,
    ChallengeExpired,
    BadAttestation,
    BadAssertion,
#pragma warning restore CS1591
}

/// <summary>Why there is no usable answer.</summary>
public enum NoAnswerCause
{
    /// <summary>The transport got no answer (connection, timeout, TLS).</summary>
    TransportFailure,

    /// <summary>
    /// The HTTP status was not 200 and not a typed <c>429</c> or <c>503</c> of README section 7.3, rule 2
    /// (a <c>429</c> or <c>503</c> with another body, or none, is this case).
    /// </summary>
    HttpStatus,

    /// <summary>Status 200, but the body is not a valid result under the contract's strict rules.</summary>
    InvalidResponse,

    /// <summary>The answer was longer than the response limit.</summary>
    ResponseTooLarge,

    /// <summary>The request was redirected; redirects are never followed.</summary>
    Redirected,
}

/// <summary>
/// What the relay answered, as a closed set of cases (README section 7): one nested type per result, plus
/// <see cref="NoAnswer"/> for everything that is not a valid 200 answer. Only this assembly can add cases.
/// </summary>
public abstract record PushOutcome
{
    private protected PushOutcome()
    {
    }

    /// <summary><c>accepted</c>: the provider accepted the push.</summary>
    public sealed record Accepted : PushOutcome;

    /// <summary><c>token_invalid</c>: the provider no longer knows the token.</summary>
    public sealed record TokenInvalid : PushOutcome;

    /// <summary><c>ticket_expired</c>: the ticket is past its lifetime.</summary>
    public sealed record TicketExpired : PushOutcome;

    /// <summary><c>ticket_invalid</c>: the ticket cannot be read or does not match this server or app.</summary>
    public sealed record TicketInvalid : PushOutcome;

    /// <summary><c>rejected</c>: the envelope is malformed or not allowed.</summary>
    /// <param name="Reason">The fixed reason.</param>
    public sealed record Rejected(RejectReason Reason) : PushOutcome;

    /// <summary><c>clock_skew</c>: <c>ts</c> is outside the relay's window.</summary>
    /// <param name="RelayTime">The relay's clock, Unix seconds. Surface it so the operator can fix the server clock.</param>
    public sealed record ClockSkew(long RelayTime) : PushOutcome;

    /// <summary><c>rate_limited</c>: a limit was reached.</summary>
    /// <param name="RetryAfterSeconds">Seconds to wait.</param>
    public sealed record RateLimited(long RetryAfterSeconds) : PushOutcome;

    /// <summary><c>unavailable</c>: the provider or the relay could not take the push.</summary>
    /// <param name="HandedOff">True when the push may be on its way to the provider.</param>
    public sealed record Unavailable(bool HandedOff) : PushOutcome;

    /// <summary>No usable answer. For an alert the push may be on its way: it must not be retried.</summary>
    /// <param name="Cause">Why there is no answer.</param>
    /// <param name="HttpStatus">The HTTP status when there was one.</param>
    public sealed record NoAnswer(NoAnswerCause Cause, int? HttpStatus = null) : PushOutcome;
}

/// <summary>
/// What the server should do with its stored data and its queue after an outcome, as the contract's table
/// prescribes (README section 7 and 7.2). A closed set of cases.
/// </summary>
public abstract record ServerAction
{
    private protected ServerAction()
    {
    }

    /// <summary><c>accepted</c>: nothing.</summary>
    public sealed record None : ServerAction;

    /// <summary><c>token_invalid</c>: delete the ticket and the content key of that device.</summary>
    public sealed record DeleteTicketAndContentKey : ServerAction;

    /// <summary><c>ticket_expired</c>: keep the row; the app renews the ticket at its next start.</summary>
    public sealed record KeepRowAwaitRenewal : ServerAction;

    /// <summary><c>ticket_invalid</c>: delete the ticket; the app registers again.</summary>
    public sealed record DeleteTicketAwaitReRegistration : ServerAction;

    /// <summary><c>rejected</c>: do not retry the same envelope; fix the cause.</summary>
    /// <param name="Reason">The fixed reason.</param>
    public sealed record DoNotRetry(RejectReason Reason) : ServerAction;

    /// <summary>An alert whose hand-off is uncertain: it may be on its way, so it must not be sent again (it could show twice).</summary>
    public sealed record DoNotRetryMayBeDelivered : ServerAction;

    /// <summary><c>clock_skew</c>: fix the clock (or sign with the relay time as the reference) and retry once.</summary>
    /// <param name="RelayTime">The relay's clock, Unix seconds.</param>
    public sealed record FixClockAndRetryOnce(long RelayTime) : ServerAction;

    /// <summary>
    /// <c>clock_skew</c> whose <c>relay_time</c> is more than 24 hours from the local clock (README section 7,
    /// "Using relay_time"): the time is ignored and the answer is handled like <c>rejected</c>. No correction,
    /// no retry; the server's clock or the answer is wrong. Only <see cref="RelayClient.SendWithClockCorrectionAsync"/>
    /// and <see cref="RetryingSender"/> produce it, because only they know the local time.
    /// </summary>
    /// <param name="RelayTime">The relay time that was ignored, Unix seconds.</param>
    public sealed record DoNotRetryRelayTimeIgnored(long RelayTime) : ServerAction;

    /// <summary><c>rate_limited</c>: retry no earlier than that many seconds after the answer.</summary>
    /// <param name="Seconds">Seconds to wait.</param>
    public sealed record RetryAfter(long Seconds) : ServerAction;

    /// <summary>Retry with exponential backoff (provably not handed off, or an idempotent push).</summary>
    public sealed record RetryWithBackoff : ServerAction;
}
