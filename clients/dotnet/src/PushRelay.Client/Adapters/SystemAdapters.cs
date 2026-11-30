using System.Security.Cryptography;

namespace PushRelay.Client.Adapters;

/// <summary>The system clock (UTC). Stateless and thread-safe.</summary>
public sealed class SystemClock : IClock
{
    /// <inheritdoc />
    public long UnixSeconds() => DateTimeOffset.UtcNow.ToUnixTimeSeconds();
}

/// <summary>The operating system's cryptographically secure random source. Stateless and thread-safe.</summary>
public sealed class SystemRandomSource : IRandomSource
{
    /// <inheritdoc />
    public int GetBytes(Span<byte> destination)
    {
        RandomNumberGenerator.Fill(destination);
        return destination.Length;
    }
}

/// <summary>A delay based on <see cref="Task.Delay(TimeSpan, CancellationToken)"/>.</summary>
public sealed class TaskDelay : IDelay
{
    /// <inheritdoc />
    public Task DelayAsync(TimeSpan duration, CancellationToken cancellationToken) => Task.Delay(duration, cancellationToken);
}
