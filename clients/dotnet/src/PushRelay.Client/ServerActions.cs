namespace PushRelay.Client;

/// <summary>The one pure function from a relay outcome to the recommended server action.</summary>
public static class ServerActions
{
    /// <summary>
    /// Maps <paramref name="outcome"/> to the action of the contract's table (README section 7), with the
    /// retry rules of section 7.2: an <c>alert</c> whose hand-off is uncertain (<c>unavailable</c> with
    /// <c>handed_off: true</c>, or no answer at all) is never retried; <c>background</c> and
    /// <c>liveactivity</c> pushes are idempotent and may be.
    /// </summary>
    public static ServerAction For(PushOutcome outcome, PushType type)
    {
        ArgumentNullException.ThrowIfNull(outcome);
        return outcome switch
        {
            PushOutcome.Accepted => new ServerAction.None(),
            PushOutcome.TokenInvalid => new ServerAction.DeleteTicketAndContentKey(),
            PushOutcome.TicketExpired => new ServerAction.KeepRowAwaitRenewal(),
            PushOutcome.TicketInvalid => new ServerAction.DeleteTicketAwaitReRegistration(),
            PushOutcome.Rejected r => new ServerAction.DoNotRetry(r.Reason),
            PushOutcome.ClockSkew c => new ServerAction.FixClockAndRetryOnce(c.RelayTime),
            PushOutcome.RateLimited l => new ServerAction.RetryAfter(l.RetryAfterSeconds),
            PushOutcome.Unavailable { HandedOff: false } => new ServerAction.RetryWithBackoff(),
            PushOutcome.Unavailable { HandedOff: true } => Uncertain(type),
            PushOutcome.NoAnswer => Uncertain(type),
            _ => throw new ArgumentException("Unknown outcome.", nameof(outcome)),
        };
    }

    private static ServerAction Uncertain(PushType type)
    {
        return type == PushType.Alert ? new ServerAction.DoNotRetryMayBeDelivered() : new ServerAction.RetryWithBackoff();
    }
}
