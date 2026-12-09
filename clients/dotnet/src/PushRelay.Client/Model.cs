using System.Diagnostics;
using System.Security.Cryptography;
using PushRelay.Client.Core;

namespace PushRelay.Client;

/// <summary>The push type of an envelope (README section 6.3).</summary>
public enum PushType
{
    /// <summary>An end-to-end encrypted alert.</summary>
    Alert,

    /// <summary>A silent push without content.</summary>
    Background,

    /// <summary>A Live Activity push.</summary>
    LiveActivity,
}

/// <summary>The delivery urgency; the profile of the relay decides which ones are allowed.</summary>
public enum Urgency
{
    /// <summary><c>normal</c>.</summary>
    Normal,

    /// <summary><c>time_sensitive</c>.</summary>
    TimeSensitive,

    /// <summary><c>critical</c>.</summary>
    Critical,
}

/// <summary>The Live Activity event.</summary>
public enum LiveActivityEvent
{
    /// <summary><c>update</c>.</summary>
    Update,

    /// <summary><c>end</c>.</summary>
    End,

    /// <summary><c>start</c> (push-to-start; only when the profile allows it).</summary>
    Start,
}

internal static class WireNames
{
    public static string Of(PushType t) => t switch
    {
        PushType.Alert => "alert",
        PushType.Background => "background",
        PushType.LiveActivity => "liveactivity",
        _ => throw new ArgumentOutOfRangeException(nameof(t)),
    };

    public static string Of(Urgency u) => u switch
    {
        Urgency.Normal => "normal",
        Urgency.TimeSensitive => "time_sensitive",
        Urgency.Critical => "critical",
        _ => throw new ArgumentOutOfRangeException(nameof(u)),
    };

    public static string Of(LiveActivityEvent e) => e switch
    {
        LiveActivityEvent.Update => "update",
        LiveActivityEvent.End => "end",
        LiveActivityEvent.Start => "start",
        _ => throw new ArgumentOutOfRangeException(nameof(e)),
    };
}

/// <summary>
/// A ticket the app handed to the server at registration. Opaque: the library checks its syntax and
/// nothing else. A ticket is a credential for pushing to one device, so <see cref="ToString"/> never shows it.
/// </summary>
[DebuggerDisplay("Ticket (redacted)")]
public sealed class Ticket : IEquatable<Ticket>
{
    private Ticket(string value)
    {
        Value = value;
    }

    /// <summary>The ticket string, for persistence and for the envelope. Handle like a secret.</summary>
    [DebuggerBrowsable(DebuggerBrowsableState.Never)]
    public string Value { get; }

    /// <summary>Wraps a ticket string; throws <see cref="ArgumentException"/> when its syntax is wrong.</summary>
    public static Ticket Parse(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return TryParse(value, out Ticket? ticket)
            ? ticket
            : throw new ArgumentException("Not a relay.v1 ticket (t1.<kid>.<b64>, at most 2048 characters).", nameof(value));
    }

    /// <summary>Wraps a ticket string when its syntax is right.</summary>
    public static bool TryParse(string? value, out Ticket ticket)
    {
        ticket = null!;
        if (!Syntax.IsTicket(value))
        {
            return false;
        }

        ticket = new Ticket(value!);
        return true;
    }

    /// <inheritdoc />
    public bool Equals(Ticket? other) => other is not null && string.Equals(Value, other.Value, StringComparison.Ordinal);

    /// <inheritdoc />
    public override bool Equals(object? obj) => Equals(obj as Ticket);

    /// <inheritdoc />
    public override int GetHashCode() => StringComparer.Ordinal.GetHashCode(Value);

    /// <inheritdoc />
    public override string ToString() => "Ticket (redacted)";
}

/// <summary>
/// The <c>device_ref</c> the relay returns with every ticket (README section 5): a hint that names "this
/// device" without the push token. It can change at any renewal, so a server keys its rows by its own
/// identity and only refreshes this value.
/// </summary>
[DebuggerDisplay("DeviceRef (redacted)")]
public sealed class DeviceRef : IEquatable<DeviceRef>
{
    private DeviceRef(string value)
    {
        Value = value;
    }

    /// <summary>The 43-character <c>b64</c> value.</summary>
    [DebuggerBrowsable(DebuggerBrowsableState.Never)]
    public string Value { get; }

    /// <summary>Wraps a device reference; throws <see cref="ArgumentException"/> when its syntax is wrong.</summary>
    public static DeviceRef Parse(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return Base64Url.TryDecodeExact(value, 32, out _)
            ? new DeviceRef(value)
            : throw new ArgumentException("Not a device reference (b64 of 32 bytes).", nameof(value));
    }

    /// <inheritdoc />
    public bool Equals(DeviceRef? other) => other is not null && string.Equals(Value, other.Value, StringComparison.Ordinal);

    /// <inheritdoc />
    public override bool Equals(object? obj) => Equals(obj as DeviceRef);

    /// <inheritdoc />
    public override int GetHashCode() => StringComparer.Ordinal.GetHashCode(Value);

    /// <inheritdoc />
    public override string ToString() => "DeviceRef (redacted)";
}

/// <summary>
/// The AES-256-GCM content key of one device and its <c>kid</c> (README section 9). The app creates the
/// key and hands it to the server; the server persists both and deletes them with the ticket.
/// </summary>
/// <remarks><see cref="Dispose"/> wipes the library's copy; copies from <see cref="ExportKey"/> are the caller's.</remarks>
[DebuggerDisplay("ContentKey {KeyId,nq} (key redacted)")]
public sealed class ContentKey : IDisposable
{
    [DebuggerBrowsable(DebuggerBrowsableState.Never)]
    private readonly byte[] _key;
    private bool _disposed;

    private ContentKey(string keyId, byte[] key)
    {
        KeyId = keyId;
        _key = key;
    }

    /// <summary>The key id (1 to 32 characters of A-Z a-z 0-9 _ -); it is sent in the clear and is in the AAD.</summary>
    public string KeyId { get; }

    /// <summary>Wraps a 32-byte key; the bytes are copied.</summary>
    public static ContentKey Create(string keyId, ReadOnlySpan<byte> key)
    {
        ArgumentNullException.ThrowIfNull(keyId);
        if (!Syntax.IsContentKid(keyId))
        {
            throw new ArgumentException("A content key id is 1 to 32 characters of A-Z a-z 0-9 _ -.", nameof(keyId));
        }

        if (key.Length != Limits.ContentKeyBytes)
        {
            throw new ArgumentException("A content key is exactly 32 bytes.", nameof(key));
        }

        return new ContentKey(keyId, key.ToArray());
    }

    /// <summary>Returns a copy of the 32 key bytes for persistence; the caller wipes it after use.</summary>
    public byte[] ExportKey()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return (byte[])_key.Clone();
    }

    /// <summary>Wipes the library's copy of the key.</summary>
    public void Dispose()
    {
        _disposed = true;
        CryptographicOperations.ZeroMemory(_key);
    }

    /// <inheritdoc />
    public override string ToString() => $"ContentKey {{ KeyId = {KeyId}, Key = redacted }}";

    internal ReadOnlySpan<byte> KeyBytes
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _key;
        }
    }
}

/// <summary>Delivery options of an envelope (README section 6).</summary>
public sealed class Delivery
{
    /// <summary>Creates the options; throws <see cref="ArgumentException"/> when a value is outside the contract's range.</summary>
    /// <param name="urgency">Required; the relay does not default it.</param>
    /// <param name="ttlSeconds">0 to 604800.</param>
    /// <param name="collapse">Optional opaque <c>b64</c> value of 1 to 32 bytes. Absent: the relay uses the envelope id.</param>
    public Delivery(Urgency urgency, int ttlSeconds, string? collapse = null)
    {
        if (!Enum.IsDefined(urgency))
        {
            throw new ArgumentOutOfRangeException(nameof(urgency), "Unknown urgency.");
        }

        if (ttlSeconds is < 0 or > Limits.MaxTtlSeconds)
        {
            throw new ArgumentOutOfRangeException(nameof(ttlSeconds), "ttl is 0 to 604800 seconds.");
        }

        if (collapse is not null && !Syntax.IsOpaque(collapse))
        {
            throw new ArgumentException("collapse is b64 (no padding) of 1 to 32 bytes.", nameof(collapse));
        }

        Urgency = urgency;
        TtlSeconds = ttlSeconds;
        Collapse = collapse;
    }

    /// <summary>The urgency.</summary>
    public Urgency Urgency { get; }

    /// <summary>The time to live in seconds.</summary>
    public int TtlSeconds { get; }

    /// <summary>The opaque collapse value, or <see langword="null"/>.</summary>
    public string? Collapse { get; }
}

/// <summary>The readable content of an alert. It is encrypted before it leaves the process.</summary>
/// <remarks>Plaintext: <see cref="ToString"/> never shows it. Strings are immutable in .NET, so they cannot be wiped.</remarks>
public sealed class AlertContent
{
    /// <summary>Creates the content.</summary>
    public AlertContent(string title, string body)
    {
        ArgumentNullException.ThrowIfNull(title);
        ArgumentNullException.ThrowIfNull(body);
        Title = title;
        Body = body;
    }

    /// <summary>Creates the content with a destination: the page a tap on the notification opens (README section 9).</summary>
    /// <param name="title">The title.</param>
    /// <param name="body">The body text.</param>
    /// <param name="destination">
    /// A destination NAME, never a URL: 1 to 32 characters of a-z 0-9 -, starting with a letter. The app maps it
    /// through its own allowlist. <see langword="null"/> writes no <c>dest</c> member.
    /// </param>
    /// <exception cref="ArgumentException"><paramref name="destination"/> is not <see langword="null"/> and not of that syntax.</exception>
    public AlertContent(string title, string body, string? destination)
        : this(title, body)
    {
        if (destination is not null && !Syntax.IsDestination(destination))
        {
            throw new ArgumentException("A destination is 1 to 32 characters of a-z, 0-9 and -, starting with a letter.", nameof(destination));
        }

        Destination = destination;
    }

    /// <summary>The title.</summary>
    [DebuggerBrowsable(DebuggerBrowsableState.Never)]
    public string Title { get; }

    /// <summary>The destination name, or <see langword="null"/> when there is none.</summary>
    public string? Destination { get; }

    /// <summary>The body text.</summary>
    [DebuggerBrowsable(DebuggerBrowsableState.Never)]
    public string Body { get; }

    /// <inheritdoc />
    public override string ToString() => "AlertContent (redacted)";
}

/// <summary>A decrypted alert (what the app side reads; used by tests and by a future app-side port).</summary>
public sealed class DecryptedAlert
{
    internal DecryptedAlert(string? title, string? body, string? id, string? destination = null)
    {
        Title = title;
        Body = body;
        Id = id;
        Destination = destination;
    }

    /// <summary>
    /// The destination name, or <see langword="null"/> when the sender left it out or sent one that is not of
    /// the syntax of README section 9 (a reader ignores an invalid destination and keeps the rest). The app maps
    /// it through its own allowlist; an unknown name means "just open the app".
    /// </summary>
    public string? Destination { get; }

    /// <summary>The title, or <see langword="null"/> when the sender left it out.</summary>
    [DebuggerBrowsable(DebuggerBrowsableState.Never)]
    public string? Title { get; }

    /// <summary>The body text, or <see langword="null"/> when the sender left it out.</summary>
    [DebuggerBrowsable(DebuggerBrowsableState.Never)]
    public string? Body { get; }

    /// <summary>The envelope id carried inside the encrypted content. A reader refuses content without one.</summary>
    public string? Id { get; }

    /// <inheritdoc />
    public override string ToString() => "DecryptedAlert (redacted)";
}

/// <summary>The localised alert of a Live Activity push: a key the profile lists and its numeric arguments.</summary>
/// <param name="Key">1 to 64 characters of A-Z a-z 0-9 . _ -.</param>
/// <param name="Args">At most 8 finite numbers; the profile declares how many the key takes.</param>
public sealed record LiveActivityAlert(string Key, IReadOnlyList<double> Args);

/// <summary>A Live Activity push (README section 6.3). State and attributes are JSON objects the library embeds as written.</summary>
public sealed class LiveActivityPush
{
    private LiveActivityPush(LiveActivityEvent kind, string token, string stateJson, string? attributesJson, long? staleAt, long? dismissAt, LiveActivityAlert? alert)
    {
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(stateJson);
        Event = kind;
        Token = token;
        StateJson = stateJson;
        AttributesJson = attributesJson;
        StaleAt = staleAt;
        DismissAt = dismissAt;
        Alert = alert;
    }

    /// <summary>The event.</summary>
    public LiveActivityEvent Event { get; }

    /// <summary>The Live Activity push token, hex.</summary>
    [DebuggerBrowsable(DebuggerBrowsableState.Never)]
    public string Token { get; }

    /// <summary>The state object as JSON text.</summary>
    [DebuggerBrowsable(DebuggerBrowsableState.Never)]
    public string StateJson { get; }

    /// <summary>The attributes object (only for <see cref="LiveActivityEvent.Start"/>).</summary>
    public string? AttributesJson { get; }

    /// <summary>Optional: when the state becomes stale (Unix seconds).</summary>
    public long? StaleAt { get; }

    /// <summary>Optional: when the system dismisses the activity (Unix seconds).</summary>
    public long? DismissAt { get; }

    /// <summary>Optional localised alert.</summary>
    public LiveActivityAlert? Alert { get; }

    /// <summary>An update of a running activity.</summary>
    public static LiveActivityPush Update(string token, string stateJson, long? staleAt = null, long? dismissAt = null, LiveActivityAlert? alert = null)
        => new(LiveActivityEvent.Update, token, stateJson, null, staleAt, dismissAt, alert);

    /// <summary>The end of an activity.</summary>
    public static LiveActivityPush End(string token, string stateJson, long? staleAt = null, long? dismissAt = null, LiveActivityAlert? alert = null)
        => new(LiveActivityEvent.End, token, stateJson, null, staleAt, dismissAt, alert);

    /// <summary>Push-to-start of an activity; carries attributes.</summary>
    public static LiveActivityPush Start(string token, string stateJson, string attributesJson, long? staleAt = null, long? dismissAt = null, LiveActivityAlert? alert = null)
    {
        ArgumentNullException.ThrowIfNull(attributesJson);
        return new LiveActivityPush(LiveActivityEvent.Start, token, stateJson, attributesJson, staleAt, dismissAt, alert);
    }

    /// <inheritdoc />
    public override string ToString() => $"LiveActivityPush {{ Event = {WireNames.Of(Event)}, Token = redacted }}";
}
