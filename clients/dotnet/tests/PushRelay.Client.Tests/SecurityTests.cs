using System.Diagnostics;
using System.Net;
using System.Reflection;
using System.Text;
using PushRelay.Client.Adapters;
using PushRelay.Client.Core;

namespace PushRelay.Client.Tests;

public class SignedBytesAreSentBytesTests
{
    [Fact]
    public async Task TheBytesTheTransportReceivesAreExactlyTheBytesTheSignatureCovers()
    {
        var transport = new FakeTransport();
        RelayClient client = TestData.Client(transport);
        using ContentKey key = TestData.Key();

        await client.SendAsync(client.CreateAlert(TestData.Ticket, key, new AlertContent("t", "b"), TestData.Normal));

        SignedEnvelope sent = Assert.Single(transport.Sent);
        (bool valid, _, string? serverId) = TestVerifier.Verify(transport.Host, sent.Body.ToArray(), sent.Signature);
        Assert.True(valid);
        using ServerIdentity identity = TestData.IdentityA();
        Assert.Equal(identity.ServerId, serverId);
    }

    [Fact]
    public async Task OverHttpTheRequestBodyIsByteIdenticalToTheSignedBodyAndTheHeaderIsTheSignature()
    {
        var handler = new CapturingHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{\"result\":\"accepted\"}") });
        using var http = new HttpClient(handler);
        var transport = new HttpRelayTransport(http, new Uri("https://push.example.test"));
        RelayClient client = TestData.Client(new FakeTransport("push.example.test"));
        var real = new RelayClient(TestData.IdentityA(), TestData.AppId, transport, new FakeClock(1795467000), new CountingRandom());

        SignedEnvelope envelope = real.Sign(real.CreateBackground(TestData.Ticket, TestData.Normal));
        PushOutcome outcome = await real.SendAsync(envelope);

        Assert.IsType<PushOutcome.Accepted>(outcome);
        Assert.NotNull(client);
        Assert.Equal(envelope.Body.ToArray(), handler.LastBody);
        Assert.Equal(envelope.Signature, handler.LastSignature);
        Assert.Equal("application/json", handler.LastContentType);
        (bool valid, _, _) = TestVerifier.Verify("push.example.test", handler.LastBody!, handler.LastSignature!);
        Assert.True(valid);
        Assert.Equal(HttpMethod.Post, handler.LastMethod);
        Assert.Equal("/v1/push", handler.LastUri!.AbsolutePath);
    }

    [Fact]
    public void ASignedEnvelopeHasNoWayToChangeItsBytes()
    {
        Assert.All(typeof(SignedEnvelope).GetProperties(), p => Assert.Null(p.SetMethod));
        Assert.Empty(typeof(SignedEnvelope).GetConstructors());
        Assert.All(typeof(IRelayTransport).GetMethods(), m => Assert.DoesNotContain(m.GetParameters(), p => p.ParameterType == typeof(byte[]) || p.ParameterType == typeof(string)));
    }
}

public class ResponseHandlingTests
{
    [Theory]
    [InlineData("not json")]
    [InlineData("{}")]
    [InlineData("{\"result\":\"accepted\",\"extra\":true}")]
    [InlineData("{\"result\":\"accepted\"} trailing")]
    [InlineData("")]
    public async Task AResponseThatIsNotValidPerTheSchemaIsNoAnswerNeverSuccess(string body)
    {
        var transport = new FakeTransport().Answer(200, body);
        RelayClient client = TestData.Client(transport);

        PushOutcome outcome = await client.SendAsync(client.CreateBackground(TestData.Ticket, TestData.Normal));

        Assert.Equal(new PushOutcome.NoAnswer(NoAnswerCause.InvalidResponse, 200), outcome);
    }

    [Theory]
    [InlineData(201)]
    [InlineData(204)]
    [InlineData(400)]
    [InlineData(429)]
    [InlineData(500)]
    [InlineData(503)]
    public async Task EveryStatusOtherThan200IsNoAnswerEvenWithAnAcceptedBody(int status)
    {
        var transport = new FakeTransport().Answer(status, "{\"result\":\"accepted\"}");
        RelayClient client = TestData.Client(transport);

        PushOutcome outcome = await client.SendAsync(client.CreateBackground(TestData.Ticket, TestData.Normal));

        Assert.Equal(new PushOutcome.NoAnswer(NoAnswerCause.HttpStatus, status), outcome);
    }

    [Fact]
    public async Task ARedirectIsNoAnswerAndNotFollowedByTheTransport()
    {
        var handler = new CapturingHandler(_ => new HttpResponseMessage(HttpStatusCode.Redirect) { Headers = { Location = new Uri("https://evil.example/v1/push") } });
        using var http = new HttpClient(handler);
        var transport = new HttpRelayTransport(http, new Uri("https://push.example.test"));
        var client = new RelayClient(TestData.IdentityA(), TestData.AppId, transport, new FakeClock(1), new CountingRandom());

        PushOutcome outcome = await client.SendAsync(client.CreateBackground(TestData.Ticket, TestData.Normal));

        Assert.Equal(new PushOutcome.NoAnswer(NoAnswerCause.Redirected, 302), outcome);
        Assert.Equal(1, handler.Calls);
    }

    [Fact]
    public async Task AnAnswerFromAnotherAddressThanTheOneRequestedIsDiscarded()
    {
        var handler = new CapturingHandler(request => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("{\"result\":\"accepted\"}"),
            RequestMessage = new HttpRequestMessage(HttpMethod.Post, "https://elsewhere.example/v1/push"),
        });
        using var http = new HttpClient(handler);
        var transport = new HttpRelayTransport(http, new Uri("https://push.example.test"));
        var client = new RelayClient(TestData.IdentityA(), TestData.AppId, transport, new FakeClock(1), new CountingRandom());

        Assert.Equal(
            new PushOutcome.NoAnswer(NoAnswerCause.Redirected, 302),
            await client.SendAsync(client.CreateBackground(TestData.Ticket, TestData.Normal)));
    }

    [Fact]
    public void TheDefaultHandlerDoesNotFollowRedirects()
    {
        using SocketsHttpHandler handler = HttpRelayTransport.CreateHandler();
        Assert.False(handler.AllowAutoRedirect);
        Assert.False(handler.UseCookies);
    }

    [Fact]
    public async Task AnOversizedResponseIsCutOffAndIsNoAnswer()
    {
        var endless = new EndlessContent();
        var handler = new CapturingHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = endless });
        using var http = new HttpClient(handler);
        var transport = new HttpRelayTransport(http, new Uri("https://push.example.test"), new HttpRelayTransportOptions { MaxResponseBytes = 256 });
        var client = new RelayClient(TestData.IdentityA(), TestData.AppId, transport, new FakeClock(1), new CountingRandom());

        PushOutcome outcome = await client.SendAsync(client.CreateBackground(TestData.Ticket, TestData.Normal));

        Assert.Equal(new PushOutcome.NoAnswer(NoAnswerCause.ResponseTooLarge, 200), outcome);
        Assert.True(endless.BytesServed <= 256 + 1, $"read {endless.BytesServed} bytes");
    }

    [Fact]
    public async Task AFakeTransportsTruncatedBodyIsNoAnswerEvenIfThePrefixLooksValid()
    {
        var transport = new FakeTransport().Answer(new TransportResponse(200, Encoding.UTF8.GetBytes("{\"result\":\"accepted\"}"), BodyTruncated: true));
        RelayClient client = TestData.Client(transport);
        Assert.Equal(
            new PushOutcome.NoAnswer(NoAnswerCause.ResponseTooLarge, 200),
            await client.SendAsync(client.CreateBackground(TestData.Ticket, TestData.Normal)));
    }

    [Fact]
    public async Task ATransportFailureIsNoAnswer()
    {
        var transport = new FakeTransport().Fail();
        RelayClient client = TestData.Client(transport);
        Assert.Equal(
            new PushOutcome.NoAnswer(NoAnswerCause.TransportFailure),
            await client.SendAsync(client.CreateBackground(TestData.Ticket, TestData.Normal)));
    }

    [Fact]
    public async Task AnHttpClientFailureAndATimeoutBecomeTransportFailuresButCallerCancellationDoesNot()
    {
        var failing = new CapturingHandler(_ => throw new HttpRequestException("boom"));
        using var http = new HttpClient(failing);
        var transport = new HttpRelayTransport(http, new Uri("https://push.example.test"));
        var client = new RelayClient(TestData.IdentityA(), TestData.AppId, transport, new FakeClock(1), new CountingRandom());
        Assert.Equal(new PushOutcome.NoAnswer(NoAnswerCause.TransportFailure), await client.SendAsync(client.CreateBackground(TestData.Ticket, TestData.Normal)));

        var hanging = new CapturingHandler(_ => throw new InvalidOperationException(), hang: true);
        using var http2 = new HttpClient(hanging);
        var slow = new HttpRelayTransport(http2, new Uri("https://push.example.test"), new HttpRelayTransportOptions { Timeout = TimeSpan.FromMilliseconds(50) });
        var client2 = new RelayClient(TestData.IdentityA(), TestData.AppId, slow, new FakeClock(1), new CountingRandom());
        Assert.Equal(new PushOutcome.NoAnswer(NoAnswerCause.TransportFailure), await client2.SendAsync(client2.CreateBackground(TestData.Ticket, TestData.Normal)));

        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client2.SendAsync(client2.CreateBackground(TestData.Ticket, TestData.Normal), cts.Token));
    }

    [Theory]
    [InlineData("http://push.example.test")]
    [InlineData("ftp://push.example.test")]
    [InlineData("https://user:pw@push.example.test")]
    public void OnlyPlainHttpsAddressesWithoutCredentialsAreAccepted(string address)
    {
        using var http = new HttpClient();
        Assert.Throws<ArgumentException>(() => new HttpRelayTransport(http, new Uri(address)));
    }

    [Fact]
    public void TheHostIsTheAuthorityIncludingANonDefaultPort()
    {
        using var http = new HttpClient();
        Assert.Equal("push.example.test", new HttpRelayTransport(http, new Uri("https://push.example.test/")).Host);
        Assert.Equal("push.example.test:8443", new HttpRelayTransport(http, new Uri("https://push.example.test:8443")).Host);
    }
}

public class NonceTests
{
    [Fact]
    public void ANonceIsNeverReusedAcrossTwoAlertsAndEveryNonceComesFromOneSourceCall()
    {
        var random = new CountingRandom();
        RelayClient client = TestData.Client(new FakeTransport(), random);
        using ContentKey key = TestData.Key();

        PushRequest first = client.CreateAlert(TestData.Ticket, key, new AlertContent("same", "same"), TestData.Normal);
        PushRequest second = client.CreateAlert(TestData.Ticket, key, new AlertContent("same", "same"), TestData.Normal);

        Assert.Equal([16, 12, 16, 12], random.RequestedLengths);
        string e1 = Nonce(client, first);
        string e2 = Nonce(client, second);
        Assert.NotEqual(e1, e2);
    }

    [Fact]
    public void SigningAndResigningDrawNothingSoNoNonceCanBeReused()
    {
        var random = new CountingRandom();
        RelayClient client = TestData.Client(new FakeTransport(), random);
        using ContentKey key = TestData.Key();
        PushRequest request = client.CreateAlert(TestData.Ticket, key, new AlertContent("a", "b"), TestData.Normal);
        int calls = random.Calls;

        client.Sign(request, 1);
        client.Sign(request, 2);

        Assert.Equal(calls, random.Calls);
    }

    [Fact]
    public void AShortReadForTheNonceIsAnErrorAndNoCiphertextIsProduced()
    {
        var random = new ScriptedRandom(new byte[16], new byte[11]);
        RelayClient client = TestData.Client(new FakeTransport(), random);
        using ContentKey key = TestData.Key();
        Assert.Throws<InvalidOperationException>(() => client.CreateAlert(TestData.Ticket, key, new AlertContent("a", "b"), TestData.Normal));
    }

    [Fact]
    public void AShortReadForTheIdIsAnError()
    {
        var random = new ScriptedRandom(new byte[15]);
        RelayClient client = TestData.Client(new FakeTransport(), random);
        Assert.Throws<InvalidOperationException>(() => client.CreateBackground(TestData.Ticket, TestData.Normal));
    }

    private static string Nonce(RelayClient client, PushRequest request)
    {
        SignedEnvelope signed = client.Sign(request, 1);
        using var doc = System.Text.Json.JsonDocument.Parse(signed.Body);
        Base64Url.TryDecode(doc.RootElement.GetProperty("body").GetProperty("e").GetString(), out byte[] blob);
        return Convert.ToHexString(blob.AsSpan(0, 12));
    }
}

public class SecretsNeverAppearTests
{
    private static readonly byte[] Seed = Enumerable.Range(0xA0, 32).Select(i => (byte)i).ToArray();
    private static readonly byte[] KeyBytes = Enumerable.Range(0x40, 32).Select(i => (byte)i).ToArray();
    private const string TicketSentinel = "t1.k1.SENTINELTICKETSECRETVALUE0123456789";
    private const string TokenSentinel = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefcafe";
    private const string PlainSentinel = "SENTINELPLAINTEXTCONTENT";

    private static string[] Needles()
    {
        return
        [
            Convert.ToHexString(Seed), Convert.ToHexString(Seed).ToLowerInvariant(), Convert.ToBase64String(Seed), Base64Url.Encode(Seed),
            Convert.ToHexString(KeyBytes), Convert.ToHexString(KeyBytes).ToLowerInvariant(), Convert.ToBase64String(KeyBytes), Base64Url.Encode(KeyBytes),
            "SENTINELTICKET", TokenSentinel, PlainSentinel,
        ];
    }

    [Fact]
    public async Task NoToStringExceptionMessageOrOutcomeOfAnyTypeContainsAPrivateKeyContentKeyTicketTokenOrPlaintext()
    {
        var texts = new List<string>();
        using ServerIdentity identity = ServerIdentity.FromPrivateKey(Seed);
        using ContentKey key = ContentKey.Create("c1", KeyBytes);
        Ticket ticket = Ticket.Parse(TicketSentinel);
        var content = new AlertContent(PlainSentinel, PlainSentinel);
        var transport = new FakeTransport().Answer(200, "{\"result\":\"rejected\",\"reason\":\"bad_body\"}");
        var client = new RelayClient(identity, TestData.AppId, transport, new FakeClock(1795467000), new CountingRandom());

        PushRequest alert = client.CreateAlert(ticket, key, content, TestData.Normal);
        LiveActivityPush la = LiveActivityPush.Update(TokenSentinel, "{\"x\":1}");
        SignedEnvelope signed = client.Sign(alert);
        PushOutcome outcome = await client.SendAsync(signed);

        texts.AddRange(
        [
            identity.ToString(), key.ToString(), ticket.ToString(), DeviceRef.Parse(Base64Url.Encode(new byte[32])).ToString(), content.ToString(),
            la.ToString(), alert.ToString(), signed.ToString(), outcome.ToString()!, new PushOutcome.NoAnswer(NoAnswerCause.HttpStatus, 500).ToString()!,
            new DecryptedAlert(PlainSentinel, PlainSentinel, "id").ToString(),
        ]);

        Action[] misuses =
        [
            () => ServerIdentity.FromPrivateKey(Seed.AsSpan(0, 31)),
            () => ContentKey.Create("bad kid", KeyBytes),
            () => ContentKey.Create("c1", KeyBytes.AsSpan(0, 31)),
            () => Ticket.Parse(TicketSentinel + "!"),
            () => client.Sign(PushRequest.ForLiveActivity(ticket, LiveActivityPush.Update(TokenSentinel + "zz", "{}"), TestData.Normal, "NSjm9jdBGmHpPHmC2NbhCg")),
            () => client.Sign(PushRequest.ForLiveActivity(ticket, LiveActivityPush.Update(TokenSentinel, "{\"a\":\"" + PlainSentinel + "\",\"a\":1}"), TestData.Normal, "NSjm9jdBGmHpPHmC2NbhCg")),
            () => client.CreateAlert(ticket, key, new AlertContent(PlainSentinel, new string('x', 3000)), TestData.Normal),
            () => client.CreateAlert(ticket, key, new AlertContent(PlainSentinel + "\ud800", "b"), TestData.Normal),
            () => client.CreateAlert(ticket, key, content, TestData.Normal, "bad group"),
            () => AlertContentCipher.EncryptWithNonce(key, "bad app!", PushType.Alert, "{}"u8, new byte[5]),
        ];
        foreach (Action misuse in misuses)
        {
            Exception ex = Assert.ThrowsAny<Exception>(misuse);
            texts.Add(ex.ToString());
            texts.Add(ex.Message);
        }

        foreach (string text in texts)
        {
            foreach (string needle in Needles())
            {
                Assert.DoesNotContain(needle, text, StringComparison.OrdinalIgnoreCase);
            }
        }

        // A disposed identity or key says so without showing anything.
        identity.Dispose();
        Assert.DoesNotContain(Convert.ToHexString(Seed), Assert.Throws<ObjectDisposedException>(identity.ExportPrivateKey).ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SensitiveMembersAreHiddenFromTheDebuggerAndNoDebuggerDisplayNamesOne()
    {
        string[] sensitive = ["_seed", "_key", "_body", "Value", "Title", "Body", "Token", "StateJson", "AttributesJson"];
        var holders = new[]
        {
            (typeof(ServerIdentity), "_seed"), (typeof(ContentKey), "_key"), (typeof(Ticket), "Value"), (typeof(DeviceRef), "Value"),
            (typeof(AlertContent), "Title"), (typeof(AlertContent), "Body"), (typeof(DecryptedAlert), "Title"), (typeof(DecryptedAlert), "Body"),
            (typeof(LiveActivityPush), "Token"), (typeof(LiveActivityPush), "StateJson"), (typeof(SignedEnvelope), "_body"),
        };
        foreach ((Type type, string member) in holders)
        {
            MemberInfo info = (MemberInfo?)type.GetProperty(member) ?? type.GetField(member, BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)!;
            DebuggerBrowsableAttribute? attribute = info.GetCustomAttribute<DebuggerBrowsableAttribute>();
            Assert.True(attribute?.State == DebuggerBrowsableState.Never, $"{type.Name}.{member} is visible to the debugger");
        }

        foreach (Type type in typeof(RelayClient).Assembly.GetTypes())
        {
            string? display = type.GetCustomAttribute<DebuggerDisplayAttribute>()?.Value;
            if (display is not null)
            {
                Assert.DoesNotContain(sensitive.Where(s => !s.StartsWith('_')).ToArray(), s => display.Contains('{' + s, StringComparison.Ordinal));
                Assert.DoesNotContain("_seed", display, StringComparison.Ordinal);
            }
        }
    }

    [Fact]
    public void NoPublicMemberReturnsRawSecretBytesExceptTheDocumentedExports()
    {
        var exports = typeof(RelayClient).Assembly.GetExportedTypes()
            .SelectMany(t => t.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly)
                .Where(m => m.ReturnType == typeof(byte[]))
                .Select(m => $"{t.Name}.{m.Name}"))
            .Order()
            .ToArray();
        Assert.Equal(["ContentKey.ExportKey", "ServerIdentity.ExportPrivateKey"], exports);
    }
}

internal sealed class CapturingHandler(Func<HttpRequestMessage, HttpResponseMessage> respond, bool hang = false) : HttpMessageHandler
{
    public int Calls { get; private set; }

    public byte[]? LastBody { get; private set; }

    public string? LastSignature { get; private set; }

    public string? LastContentType { get; private set; }

    public HttpMethod? LastMethod { get; private set; }

    public Uri? LastUri { get; private set; }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Calls++;
        LastMethod = request.Method;
        LastUri = request.RequestUri;
        LastBody = request.Content is null ? null : await request.Content.ReadAsByteArrayAsync(cancellationToken);
        LastContentType = request.Content?.Headers.ContentType?.ToString();
        LastSignature = request.Headers.TryGetValues("Relay-Signature", out IEnumerable<string>? values) ? string.Join(",", values) : null;
        if (hang)
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
        }

        HttpResponseMessage response = respond(request);
        response.RequestMessage ??= request;
        return response;
    }
}

internal sealed class EndlessContent : HttpContent
{
    public long BytesServed { get; set; }

    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => throw new NotSupportedException();

    protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult<Stream>(new EndlessStream(this));

    protected override bool TryComputeLength(out long length)
    {
        length = -1;
        return false;
    }

    private sealed class EndlessStream(EndlessContent owner) : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => Fill(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer) => Fill(buffer);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => ValueTask.FromResult(Fill(buffer.Span));

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        private int Fill(Span<byte> buffer)
        {
            int n = Math.Min(buffer.Length, 64);
            buffer[..n].Fill((byte)'x');
            owner.BytesServed += n;
            return n;
        }
    }
}
