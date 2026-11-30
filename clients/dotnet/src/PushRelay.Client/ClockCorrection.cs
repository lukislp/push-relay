using PushRelay.Client.Core;

namespace PushRelay.Client;

/// <summary>
/// The one-shot timestamp correction of README section 7, "Using relay_time", as two pure functions. A client
/// may use the <c>relay_time</c> of a <c>clock_skew</c> answer to correct the <c>ts</c> of ONE retry of the same
/// request. It never keeps an offset between its clock and the relay's and never corrects another request:
/// a stored offset would let one forged answer move every later timestamp.
/// </summary>
public static class ClockCorrection
{
    /// <summary>A <c>relay_time</c> further than this (24 hours) from the local clock is ignored.</summary>
    public const long MaxDeviationSeconds = Limits.MaxRelayTimeDeviationSeconds;

    /// <summary>
    /// Whether <paramref name="relayTime"/> may be used: a Unix time within 0 to 2^53 that differs from the
    /// local clock by at most 24 hours (86400 seconds; exactly 24 hours is still usable). Otherwise the answer
    /// is handled like <c>rejected</c>: no retry and no correction.
    /// </summary>
    /// <param name="relayTime">The <c>relay_time</c> of the answer.</param>
    /// <param name="localNow">The local clock, Unix seconds, when the answer arrived.</param>
    public static bool IsUsable(long relayTime, long localNow)
    {
        if (relayTime is < 0 or > Limits.MaxSafeInteger || localNow is < 0 or > Limits.MaxSafeInteger)
        {
            return false;
        }

        return Math.Abs(relayTime - localNow) <= MaxDeviationSeconds;
    }

    /// <summary>
    /// The <c>ts</c> of the one retry: <paramref name="relayTime"/> plus the time waited, that is the local
    /// seconds between the answer and the signing (never negative).
    /// </summary>
    /// <param name="relayTime">The <c>relay_time</c> of the answer; it must be usable (<see cref="IsUsable"/>).</param>
    /// <param name="localAtAnswer">The local clock when the answer arrived.</param>
    /// <param name="localAtSigning">The local clock when the retry is signed.</param>
    public static long CorrectedTimestamp(long relayTime, long localAtAnswer, long localAtSigning)
    {
        return relayTime + Math.Max(0, localAtSigning - localAtAnswer);
    }
}
