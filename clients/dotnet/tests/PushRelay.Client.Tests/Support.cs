using System.Reflection;
using System.Text;
using System.Text.Json;
using PushRelay.Client.Core;

[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace PushRelay.Client.Tests;

/// <summary>Loads the contract's vectors in place (relative to the repository, never copied).</summary>
internal static class Vectors
{
    public static string Directory => Metadata("VectorsDirectory");

    public static string SourceDirectory => Metadata("SourceDirectory");

    public static JsonDocument Load(string file)
    {
        return JsonDocument.Parse(File.ReadAllBytes(Path.Combine(Directory, file)));
    }

    public static byte[] Hex(string hex) => Convert.FromHexString(hex);

    public static byte[] SeedA => Hex(Load("keys.json").RootElement.GetProperty("server_a").GetProperty("seed_hex").GetString()!);

    public static byte[] SeedB => Hex(Load("keys.json").RootElement.GetProperty("server_b").GetProperty("seed_hex").GetString()!);

    public static byte[] BodyBytes(JsonElement testCase)
    {
        return testCase.TryGetProperty("body_b64", out JsonElement b64)
            ? FromBase64Loose(b64.GetString()!)
            : Encoding.UTF8.GetBytes(testCase.GetProperty("body").GetString()!);
    }

    private static byte[] FromBase64Loose(string text)
    {
        string standard = text.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(standard.PadRight(standard.Length + ((4 - (standard.Length % 4)) % 4), '='));
    }

    private static string Metadata(string key)
    {
        return typeof(Vectors).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>().Single(a => a.Key == key).Value!;
    }
}

internal sealed class FakeClock(long now) : IClock
{
    public long Now { get; set; } = now;

    public long UnixSeconds() => Now;
}

/// <summary>Hands out scripted byte arrays and records every call (so tests count draws and lengths).</summary>
internal sealed class ScriptedRandom : IRandomSource
{
    private readonly Queue<byte[]> _script;

    public ScriptedRandom(params byte[][] script)
    {
        _script = new Queue<byte[]>(script);
    }

    public List<int> RequestedLengths { get; } = [];

    public int Calls => RequestedLengths.Count;

    public int GetBytes(Span<byte> destination)
    {
        RequestedLengths.Add(destination.Length);
        byte[] next = _script.Dequeue();
        next.AsSpan(0, Math.Min(next.Length, destination.Length)).CopyTo(destination);
        return Math.Min(next.Length, destination.Length);
    }
}

/// <summary>Deterministic, never repeating bytes for tests that only need "some random".</summary>
internal sealed class CountingRandom : IRandomSource
{
    private byte _counter;

    public List<int> RequestedLengths { get; } = [];

    public int Calls => RequestedLengths.Count;

    public int GetBytes(Span<byte> destination)
    {
        RequestedLengths.Add(destination.Length);
        for (int i = 0; i < destination.Length; i++)
        {
            destination[i] = unchecked((byte)(_counter + i));
        }

        _counter = unchecked((byte)(_counter + 37));
        return destination.Length;
    }
}

internal sealed class FakeDelay : IDelay
{
    public List<TimeSpan> Delays { get; } = [];

    public Task DelayAsync(TimeSpan duration, CancellationToken cancellationToken)
    {
        Delays.Add(duration);
        return Task.CompletedTask;
    }
}

internal sealed class FakeTransport(string host = "push.example.test") : IRelayTransport
{
    private readonly Queue<object> _answers = new();

    public string Host { get; } = host;

    public List<SignedEnvelope> Sent { get; } = [];

    public FakeTransport Answer(int status, string body)
    {
        _answers.Enqueue(new TransportResponse(status, Encoding.UTF8.GetBytes(body)));
        return this;
    }

    public FakeTransport Answer(TransportResponse response)
    {
        _answers.Enqueue(response);
        return this;
    }

    public FakeTransport Fail()
    {
        _answers.Enqueue(new RelayTransportException("fake"));
        return this;
    }

    public Task<TransportResponse> SendAsync(SignedEnvelope envelope, CancellationToken cancellationToken)
    {
        Sent.Add(envelope);
        object next = _answers.Count > 0 ? _answers.Dequeue() : new TransportResponse(200, Encoding.UTF8.GetBytes("{\"result\":\"accepted\"}"));
        return next switch
        {
            TransportResponse r => Task.FromResult(r),
            RelayTransportException e => Task.FromException<TransportResponse>(e),
            _ => throw new InvalidOperationException(),
        };
    }
}

/// <summary>The verifier side of README sections 6.1 and 6.2 steps 1 to 3 (test only; the library only signs).</summary>
internal static class TestVerifier
{
    public static (bool Valid, string? Reason, string? ServerId) Verify(string host, byte[] body, string signatureHeader)
    {
        if (body.Length > Limits.MaxEnvelopeBytes)
        {
            return (false, "too_large", null);
        }

        ScanStatus scan = JsonScanner.Scan(body, 16, allowNull: true);
        if (scan is ScanStatus.NotAnObject or ScanStatus.Malformed or ScanStatus.BadNumber or ScanStatus.NullValue)
        {
            return (false, "malformed", null);
        }

        if (scan == ScanStatus.DuplicateKey)
        {
            return (false, "duplicate_key", null);
        }

        using JsonDocument doc = JsonDocument.Parse(body);
        if (!doc.RootElement.TryGetProperty("pub", out JsonElement pubElement)
            || pubElement.ValueKind != JsonValueKind.String
            || !Base64Url.TryDecodeExact(pubElement.GetString(), 32, out byte[] pub))
        {
            return (false, "bad_public_key", null);
        }

        if (!Base64Url.TryDecodeExact(signatureHeader, 64, out byte[] signature)
            || !Ed25519Primitive.Verify(signature, pub, EnvelopeSerializer.SignatureInput(host, body)))
        {
            return (false, "bad_signature", null);
        }

        return (true, null, Base64Url.Encode(System.Security.Cryptography.SHA256.HashData(pub)));
    }
}

internal static class TestData
{
    public const string AppId = "example-app";

    public static readonly Ticket Ticket = Ticket.Parse("t1.k1.QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo");

    public static readonly Delivery Normal = new(Urgency.Normal, 3600);

    public static ServerIdentity IdentityA() => ServerIdentity.FromPrivateKey(Vectors.SeedA);

    public static ContentKey Key(string kid = "c1") => ContentKey.Create(kid, Enumerable.Range(1, 32).Select(i => (byte)i).ToArray());

    public static RelayClient Client(FakeTransport transport, IRandomSource? random = null, long now = 1795467000)
    {
        return new RelayClient(IdentityA(), AppId, transport, new FakeClock(now), random ?? new CountingRandom());
    }
}
