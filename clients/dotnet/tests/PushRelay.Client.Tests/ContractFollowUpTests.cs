using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using PushRelay.Client.Adapters;
using PushRelay.Client.Core;

namespace PushRelay.Client.Tests;

/// <summary>Typed 429 and 503 answers and the cap for answers (README section 7.3, rules 1 to 3).</summary>
public class ReadingAnAnswerTests
{
    private const string RateLimited = "{\"result\":\"rate_limited\",\"retry_after\":5}";
    private const string UnavailableNotHandedOff = "{\"result\":\"unavailable\",\"handed_off\":false}";
    private const string UnavailableHandedOff = "{\"result\":\"unavailable\",\"handed_off\":true}";

    private static Task<PushOutcome> SendAsync(int status, string body)
    {
        RelayClient client = TestData.Client(new FakeTransport().Answer(status, body));
        return client.SendAsync(client.CreateBackground(TestData.Ticket, TestData.Normal));
    }

    [Fact]
    public async Task A429WithARateLimitedBodyIsThatResult()
    {
        Assert.Equal(new PushOutcome.RateLimited(5), await SendAsync(429, RateLimited));
    }

    [Theory]
    [InlineData(UnavailableNotHandedOff, false)]
    [InlineData(UnavailableHandedOff, true)]
    public async Task A503WithAnUnavailableBodyIsThatResult(string body, bool handedOff)
    {
        Assert.Equal(new PushOutcome.Unavailable(handedOff), await SendAsync(503, body));
    }

    [Theory]
    [InlineData(429, "")]
    [InlineData(429, "not json")]
    [InlineData(429, "{\"result\":\"accepted\"}")]
    [InlineData(429, UnavailableNotHandedOff)]
    [InlineData(429, "{\"result\":\"rejected\",\"reason\":\"bad_body\"}")]
    [InlineData(429, "{\"result\":\"rate_limited\"}")]
    [InlineData(429, "{\"result\":\"rate_limited\",\"retry_after\":5,\"extra\":1}")]
    [InlineData(429, "{\"result\":\"rate_limited\",\"retry_after\":5.0}")]
    [InlineData(429, "{\"result\":\"rate_limited\",\"retry_after\":-1}")]
    [InlineData(503, "")]
    [InlineData(503, "{\"status\":\"unavailable\"}")]
    [InlineData(503, RateLimited)]
    [InlineData(503, "{\"result\":\"accepted\"}")]
    [InlineData(503, "{\"result\":\"unavailable\"}")]
    [InlineData(503, "{\"result\":\"unavailable\",\"handed_off\":null}")]
    [InlineData(500, UnavailableHandedOff)]
    [InlineData(500, UnavailableNotHandedOff)]
    [InlineData(502, RateLimited)]
    [InlineData(504, UnavailableNotHandedOff)]
    [InlineData(400, RateLimited)]
    [InlineData(403, UnavailableNotHandedOff)]
    [InlineData(404, "{\"result\":\"accepted\"}")]
    [InlineData(201, "{\"result\":\"accepted\"}")]
    public async Task AnyOtherStatusOrBodyIsNoAnswer(int status, string body)
    {
        Assert.Equal(new PushOutcome.NoAnswer(NoAnswerCause.HttpStatus, status), await SendAsync(status, body));
    }

    [Fact]
    public async Task A200WithATypedBodyStillNeedsNoStatusKindMatch()
    {
        Assert.Equal(new PushOutcome.RateLimited(5), await SendAsync(200, RateLimited));
        Assert.Equal(new PushOutcome.Unavailable(false), await SendAsync(200, UnavailableNotHandedOff));
    }

    [Fact]
    public async Task TheRetryAfterHeaderIsNotTrustedOverTheBody()
    {
        var handler = new CapturingHandler(_ =>
        {
            var response = new HttpResponseMessage((HttpStatusCode)429) { Content = new StringContent(RateLimited) };
            response.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(999));
            return response;
        });
        using var http = new HttpClient(handler);
        var transport = new HttpRelayTransport(http, new Uri("https://push.example.test"));
        var client = new RelayClient(TestData.IdentityA(), TestData.AppId, transport, new FakeClock(1795467000), new CountingRandom());

        PushOutcome outcome = await client.SendAsync(client.CreateBackground(TestData.Ticket, TestData.Normal));

        Assert.Equal(new PushOutcome.RateLimited(5), outcome);
    }

    [Fact]
    public async Task A429WithOnlyAHeaderAndNoBodyIsNoAnswer()
    {
        var handler = new CapturingHandler(_ =>
        {
            var response = new HttpResponseMessage((HttpStatusCode)429);
            response.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(7));
            return response;
        });
        using var http = new HttpClient(handler);
        var transport = new HttpRelayTransport(http, new Uri("https://push.example.test"));
        var client = new RelayClient(TestData.IdentityA(), TestData.AppId, transport, new FakeClock(1795467000), new CountingRandom());

        Assert.Equal(
            new PushOutcome.NoAnswer(NoAnswerCause.HttpStatus, 429),
            await client.SendAsync(client.CreateBackground(TestData.Ticket, TestData.Normal)));
    }

    [Fact]
    public async Task AnEdgeAnswerThatProvablyDidNotReachTheProviderLetsAnAlertBeRetried()
    {
        var transport = new FakeTransport().Answer(503, UnavailableNotHandedOff).Answer(429, RateLimited).Answer(200, "{\"result\":\"accepted\"}");
        var clock = new FakeClock(1000);
        var client = new RelayClient(TestData.IdentityA(), TestData.AppId, transport, clock, new CountingRandom());
        var delay = new FakeDelay();
        var sender = new RetryingSender(client, clock, delay, new CountingRandom(), new RetryOptions { MaxAttempts = 4 });
        using ContentKey key = TestData.Key();

        SendReport report = await sender.SendAsync(client.CreateAlert(TestData.Ticket, key, new AlertContent("t", "b"), TestData.Normal));

        Assert.IsType<PushOutcome.Accepted>(report.Outcome);
        Assert.Equal(3, report.Attempts);
        Assert.Equal(2, delay.Delays.Count);
        Assert.Equal(TimeSpan.FromSeconds(5), delay.Delays[1]);
    }

    [Fact]
    public async Task A503WhoseHandOffIsUncertainStillStopsAnAlert()
    {
        var transport = new FakeTransport().Answer(503, UnavailableHandedOff);
        var clock = new FakeClock(1000);
        var client = new RelayClient(TestData.IdentityA(), TestData.AppId, transport, clock, new CountingRandom());
        var sender = new RetryingSender(client, clock, new FakeDelay(), new CountingRandom());
        using ContentKey key = TestData.Key();

        SendReport report = await sender.SendAsync(client.CreateAlert(TestData.Ticket, key, new AlertContent("t", "b"), TestData.Normal));

        Assert.Equal(1, report.Attempts);
        Assert.IsType<ServerAction.DoNotRetryMayBeDelivered>(report.Action);
    }

    private static string PaddedAccepted(int length)
    {
        const string result = "{\"result\":\"accepted\"}";
        return result + new string(' ', length - result.Length);
    }

    [Fact]
    public async Task TheCapForAnswersIs4096BytesAndALongerAnswerIsNoAnswer()
    {
        Assert.Equal(4096, Limits.MaxResponseBytes);
        Assert.Equal(4096, new HttpRelayTransportOptions().MaxResponseBytes);

        Assert.IsType<PushOutcome.Accepted>(await SendAsync(200, PaddedAccepted(4096)));
        Assert.Equal(new PushOutcome.NoAnswer(NoAnswerCause.ResponseTooLarge, 200), await SendAsync(200, PaddedAccepted(4097)));

        // A typed 429 of the same length is no answer too.
        string longRateLimited = RateLimited + new string(' ', 4097 - RateLimited.Length);
        Assert.IsType<PushOutcome.NoAnswer>(await SendAsync(429, longRateLimited));
        Assert.Equal(new PushOutcome.RateLimited(5), await SendAsync(429, longRateLimited[..4096]));
    }

    [Fact]
    public async Task ATransportThatAllowsMoreThan4096BytesStillGetsTheCap()
    {
        var handler = new CapturingHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(PaddedAccepted(5000)) });
        using var http = new HttpClient(handler);
        var transport = new HttpRelayTransport(http, new Uri("https://push.example.test"), new HttpRelayTransportOptions { MaxResponseBytes = 100000 });
        var client = new RelayClient(TestData.IdentityA(), TestData.AppId, transport, new FakeClock(1795467000), new CountingRandom());

        Assert.Equal(
            new PushOutcome.NoAnswer(NoAnswerCause.ResponseTooLarge, 200),
            await client.SendAsync(client.CreateBackground(TestData.Ticket, TestData.Normal)));
    }
}

/// <summary>The shapes of result.schema.json and the vocabulary of README section 7.1.</summary>
public class ResultShapeTests
{
    private static readonly string[] Reasons =
    [
        "too_large", "malformed", "duplicate_key", "unknown_field", "bad_public_key", "bad_signature", "unsupported_version",
        "app_mismatch", "type_not_allowed", "urgency_not_allowed", "bad_id", "bad_delivery", "bad_body", "bad_state",
        "event_not_allowed", "bad_platform", "bad_environment", "bad_token", "bad_server_id", "bad_ticket",
        "bad_challenge", "challenge_expired", "bad_attestation", "bad_assertion",
    ];

    [Fact]
    public void TheVocabularyIsExactlyTheReasonsOfTheSchemaAndOfSection71()
    {
        string schemaPath = Path.Combine(Vectors.Directory, "..", "result.schema.json");
        using JsonDocument schema = JsonDocument.Parse(File.ReadAllBytes(schemaPath));
        string[] fromSchema = schema.RootElement.GetProperty("oneOf").EnumerateArray()
            .Where(b => b.GetProperty("properties").TryGetProperty("reason", out _))
            .SelectMany(b => b.GetProperty("properties").GetProperty("reason").GetProperty("enum").EnumerateArray())
            .Select(e => e.GetString()!)
            .ToArray();

        Assert.Equal(Reasons.Order(), fromSchema.Order());
        Assert.Equal(Reasons.Order(), Enum.GetValues<RejectReason>().Select(ResultParser.WireName).Order());
    }

    [Theory]
    [InlineData("bad_challenge", RejectReason.BadChallenge)]
    [InlineData("challenge_expired", RejectReason.ChallengeExpired)]
    [InlineData("bad_attestation", RejectReason.BadAttestation)]
    [InlineData("bad_assertion", RejectReason.BadAssertion)]
    public void ARejectedWithAReasonOfTheTableIsReadWhicheverEndpointGivesIt(string reason, RejectReason expected)
    {
        Assert.True(ResultParser.TryParse(Encoding.UTF8.GetBytes("{\"result\":\"rejected\",\"reason\":\"" + reason + "\"}"), out PushOutcome outcome));
        Assert.Equal(new PushOutcome.Rejected(expected), outcome);
    }

    [Theory]
    [InlineData("{\"result\":\"accepted\",\"x\":1}")]
    [InlineData("{\"result\":\"token_invalid\",\"x\":1}")]
    [InlineData("{\"result\":\"ticket_expired\",\"x\":1}")]
    [InlineData("{\"result\":\"ticket_invalid\",\"x\":1}")]
    [InlineData("{\"result\":\"rejected\",\"reason\":\"bad_body\",\"x\":1}")]
    [InlineData("{\"result\":\"clock_skew\",\"relay_time\":1,\"x\":1}")]
    [InlineData("{\"result\":\"rate_limited\",\"retry_after\":1,\"x\":1}")]
    [InlineData("{\"result\":\"unavailable\",\"handed_off\":true,\"x\":1}")]
    [InlineData("{\"result\":\"rate_limited\",\"retry_after\":1,\"relay_time\":1}")]
    [InlineData("{\"result\":\"rejected\",\"reason\":\"bad_body\",\"handed_off\":true}")]
    [InlineData("{\"result\":\"unavailable\",\"retry_after\":1}")]
    [InlineData("{\"result\":\"accepted\",\"ticket\":\"t1.k.x\",\"device_ref\":\"x\",\"expires_at\":1}")]
    [InlineData("{\"challenge\":\"c1.k.x.y\"}")]
    [InlineData("{\"result\":\"rejected\",\"reason\":\"bad_body \"}")]
    [InlineData("{\"result\":\"rejected\",\"reason\":\"\"}")]
    [InlineData("{\"result\":\"rejected\",\"reason\":\"bad_body\",\"reason\":\"bad_body\"}")]
    public void AnExtraOrForeignMemberMakesTheAnswerNoAnswer(string json)
    {
        Assert.False(ResultParser.TryParse(Encoding.UTF8.GetBytes(json), out _));
    }

    [Fact]
    public void ABodyWithAByteOrderMarkOrInvalidUtf8IsNoAnswer()
    {
        byte[] bom = [0xEF, 0xBB, 0xBF, .. "{\"result\":\"accepted\"}"u8];
        Assert.False(ResultParser.TryParse(bom, out _));
        byte[] invalid = [.. "{\"result\":\"rejected\",\"reason\":\"bad_body\",\"x\":\""u8, 0xC3, 0x28, .. "\"}"u8];
        Assert.False(ResultParser.TryParse(invalid, out _));
    }

    [Fact]
    public async Task AnUnknownReasonOnA200IsNoAnswerNeverARefusalTheClientUnderstands()
    {
        RelayClient client = TestData.Client(new FakeTransport().Answer(200, "{\"result\":\"rejected\",\"reason\":\"from_a_later_contract\"}"));
        Assert.Equal(
            new PushOutcome.NoAnswer(NoAnswerCause.InvalidResponse, 200),
            await client.SendAsync(client.CreateBackground(TestData.Ticket, TestData.Normal)));
    }
}

/// <summary>Depth of 16 levels and no null anywhere (README section 1, rules 5 and 6).</summary>
public class JsonLevelTests
{
    private static string NestedObjects(int levelOfTheScalar)
    {
        // The scalar stands at the given level: the top-level object is level 0, so it needs that many objects.
        return string.Concat(Enumerable.Repeat("{\"a\":", levelOfTheScalar)) + "1" + new string('}', levelOfTheScalar);
    }

    private static string NestedArrays(int levelOfTheScalar)
    {
        return "{\"a\":" + new string('[', levelOfTheScalar - 1) + "1" + new string(']', levelOfTheScalar - 1) + "}";
    }

    [Fact]
    public void ALimitOf16LevelsAcceptsLevel16AndRefusesLevel17()
    {
        Assert.Equal(16, Limits.MaxJsonLevel);
        Assert.Equal(ScanStatus.Ok, JsonScanner.Scan(Encoding.UTF8.GetBytes(NestedObjects(16)), 16, allowNull: false));
        Assert.Equal(ScanStatus.Malformed, JsonScanner.Scan(Encoding.UTF8.GetBytes(NestedObjects(17)), 16, allowNull: false));
        Assert.Equal(ScanStatus.Ok, JsonScanner.Scan(Encoding.UTF8.GetBytes(NestedArrays(16)), 16, allowNull: false));
        Assert.Equal(ScanStatus.Malformed, JsonScanner.Scan(Encoding.UTF8.GetBytes(NestedArrays(17)), 16, allowNull: false));
    }

    [Fact]
    public void AnEmptyContainerAtLevel16IsAValueAtLevel16AndOneAtLevel17IsNot()
    {
        string atSixteen = "{\"a\":" + new string('[', 15) + "[]" + new string(']', 15) + "}";
        string atSeventeen = "{\"a\":" + new string('[', 16) + "[]" + new string(']', 16) + "}";
        Assert.Equal(ScanStatus.Ok, JsonScanner.Scan(Encoding.UTF8.GetBytes(atSixteen), 16, allowNull: false));
        Assert.Equal(ScanStatus.Malformed, JsonScanner.Scan(Encoding.UTF8.GetBytes(atSeventeen), 16, allowNull: false));
    }

    [Fact]
    public void TheEmbeddedLimitIsTheEnvelopeLimitMinusTheTwoLevelsOfTheStateMember()
    {
        Assert.Equal(14, Limits.MaxEmbeddedJsonDepth);
        Assert.Equal(ScanStatus.Ok, JsonScanner.Scan(Encoding.UTF8.GetBytes(NestedObjects(14)), Limits.MaxEmbeddedJsonDepth, allowNull: false));
        Assert.Equal(ScanStatus.Malformed, JsonScanner.Scan(Encoding.UTF8.GetBytes(NestedObjects(15)), Limits.MaxEmbeddedJsonDepth, allowNull: false));
    }

    [Theory]
    [InlineData("{\"a\":null}")]
    [InlineData("{\"a\":[null]}")]
    [InlineData("{\"a\":[1,null]}")]
    [InlineData("{\"a\":[[1,[null]]]}")]
    [InlineData("{\"a\":{\"b\":[{\"c\":null}]}}")]
    public void NullIsRefusedAnywhereArrayElementsIncluded(string json)
    {
        Assert.Equal(ScanStatus.NullValue, JsonScanner.Scan(Encoding.UTF8.GetBytes(json), 16, allowNull: false));
        Assert.Equal(ScanStatus.Ok, JsonScanner.Scan(Encoding.UTF8.GetBytes(json), 16, allowNull: true));
    }

    [Theory]
    [InlineData("{\"a\":[null]}")]
    [InlineData("{\"a\":[1,[null]]}")]
    public void ANullInsideAStateOrAttributesIsRefusedWhenBuilding(string state)
    {
        RelayClient client = TestData.Client(new FakeTransport());
        PushRequest Build() => PushRequest.ForLiveActivity(TestData.Ticket, LiveActivityPush.Update("deadbeefdeadbeefdeadbeefdeadbeef", state), TestData.Normal, "NSjm9jdBGmHpPHmC2NbhCg");
        Assert.Throws<ArgumentException>(() => client.Sign(Build()));
    }

    [Fact]
    public void AnEnvelopeBodyWithAStateAtTheLimitIsAcceptedByTheReferenceReadingOfTheWholeDocument()
    {
        RelayClient client = TestData.Client(new FakeTransport());
        string state = NestedObjects(14);
        PushRequest request = PushRequest.ForLiveActivity(TestData.Ticket, LiveActivityPush.Update("deadbeefdeadbeefdeadbeefdeadbeef", state), TestData.Normal, "NSjm9jdBGmHpPHmC2NbhCg");

        SignedEnvelope signed = client.Sign(request);

        Assert.Equal(ScanStatus.Ok, JsonScanner.Scan(signed.Body.Span, 16, allowNull: false));
        Assert.Equal(16, MaxLevelOf(signed.Body.Span));
    }

    private static int MaxLevelOf(ReadOnlySpan<byte> json)
    {
        for (int level = 0; level < 40; level++)
        {
            if (JsonScanner.Scan(json, level, allowNull: false) == ScanStatus.Ok)
            {
                return level;
            }
        }

        return -1;
    }

    private static string Encrypt(ContentKey key, string plaintext)
    {
        return AlertContentCipher.EncryptWithNonce(key, TestData.AppId, PushType.Alert, Encoding.UTF8.GetBytes(plaintext), new byte[12]);
    }

    [Fact]
    public void TheContentReaderAppliesTheSameLimitsToThePlaintext()
    {
        using ContentKey key = TestData.Key();
        const string head = "{\"body\":\"b\",\"id\":\"NSjm9jdBGmHpPHmC2NbhCg\",\"x\":";

        string level16 = head + new string('[', 15) + "1" + new string(']', 15) + "}";
        string level17 = head + new string('[', 16) + "1" + new string(']', 16) + "}";
        Assert.NotNull(AlertContentCipher.TryDecrypt(key, TestData.AppId, PushType.Alert, Encrypt(key, level16)));
        Assert.Null(AlertContentCipher.TryDecrypt(key, TestData.AppId, PushType.Alert, Encrypt(key, level17)));

        foreach (string nullMember in new[] { head + "null}", head + "[null]}", head + "[[1],[null]]}" })
        {
            Assert.Null(AlertContentCipher.TryDecrypt(key, TestData.AppId, PushType.Alert, Encrypt(key, nullMember)));
        }
    }

    [Fact]
    public void AnAlertWithAnEmptyTitleOrAnEmptyBodyStillHasATitleAndABodyPresentForTheReader()
    {
        using ContentKey key = TestData.Key();
        const string id = "NSjm9jdBGmHpPHmC2NbhCg";
        foreach ((string title, string body) in new[] { ("", "text"), ("text", ""), ("", "") })
        {
            byte[] plaintext = AlertContentCipher.BuildPlaintext(new AlertContent(title, body), id);

            // The writer always writes both members, in the order body, id, title (section 9 allows it).
            Assert.Equal("{\"body\":\"" + body + "\",\"id\":\"" + id + "\",\"title\":\"" + title + "\"}", Encoding.UTF8.GetString(plaintext));
            string e = AlertContentCipher.Encrypt(key, TestData.AppId, id, new AlertContent(title, body), new CountingRandom());
            DecryptedAlert? read = AlertContentCipher.TryDecrypt(key, TestData.AppId, PushType.Alert, e);

            // An empty string is a present string: the reader's "at least one of title and body present" holds.
            Assert.NotNull(read);
            Assert.Equal(title, read.Title);
            Assert.Equal(body, read.Body);
        }
    }
}

/// <summary>The one-shot correction from relay_time (README section 7, "Using relay_time").</summary>
public class ClockCorrectionTests
{
    private const string Skew = "{\"result\":\"clock_skew\",\"relay_time\":5000}";
    private const string Accepted = "{\"result\":\"accepted\"}";

    [Theory]
    [InlineData(1000, 1000, true)]
    [InlineData(1000 + 86400, 1000, true)]
    [InlineData(100000 - 86400, 100000, true)]
    [InlineData(1000 + 86401, 1000, false)]
    [InlineData(100000, 100000 + 86401, false)]
    [InlineData(-1, 0, false)]
    [InlineData(9007199254740993, 9007199254740992, false)]
    public void ARelayTimeMoreThan24HoursFromTheLocalClockIsNotUsable(long relayTime, long localNow, bool usable)
    {
        Assert.Equal(usable, ClockCorrection.IsUsable(relayTime, localNow));
    }

    [Fact]
    public void TheCorrectedTimestampIsRelayTimePlusTheTimeWaitedAndNeverLess()
    {
        Assert.Equal(5000, ClockCorrection.CorrectedTimestamp(5000, 1000, 1000));
        Assert.Equal(5003, ClockCorrection.CorrectedTimestamp(5000, 1000, 1003));
        Assert.Equal(5000, ClockCorrection.CorrectedTimestamp(5000, 1000, 990));
    }

    private sealed class WaitingTransport(FakeTransport inner, FakeClock clock, long secondsPerSend) : IRelayTransport
    {
        public string Host => inner.Host;

        public Task<TransportResponse> SendAsync(SignedEnvelope envelope, CancellationToken cancellationToken)
        {
            clock.Now += secondsPerSend;
            return inner.SendAsync(envelope, cancellationToken);
        }
    }

    private static (RelayClient Client, FakeTransport Transport, FakeClock Clock) Setup(long secondsPerSend = 0)
    {
        var inner = new FakeTransport();
        var clock = new FakeClock(1000);
        var client = new RelayClient(TestData.IdentityA(), TestData.AppId, new WaitingTransport(inner, clock, secondsPerSend), clock, new CountingRandom());
        return (client, inner, clock);
    }

    private static string Member(SignedEnvelope s, string name)
    {
        using JsonDocument doc = JsonDocument.Parse(s.Body);
        JsonElement e = doc.RootElement.GetProperty(name);
        return e.ValueKind == JsonValueKind.Object ? e.GetProperty("e").GetString()! : e.ToString();
    }

    [Fact]
    public async Task OneRetryIsSignedWithTheRelayTimeAndKeepsIdAndCiphertext()
    {
        (RelayClient client, FakeTransport transport, _) = Setup();
        transport.Answer(200, Skew).Answer(200, Accepted);
        using ContentKey key = TestData.Key();
        PushRequest request = client.CreateAlert(TestData.Ticket, key, new AlertContent("t", "b"), TestData.Normal);

        SendReport report = await client.SendWithClockCorrectionAsync(request);

        Assert.IsType<PushOutcome.Accepted>(report.Outcome);
        Assert.Equal(2, report.Attempts);
        Assert.Equal(1000, transport.Sent[0].Timestamp);
        Assert.Equal(5000, transport.Sent[1].Timestamp);
        Assert.Equal(Member(transport.Sent[0], "id"), Member(transport.Sent[1], "id"));
        Assert.Equal(Member(transport.Sent[0], "body"), Member(transport.Sent[1], "body"));
        Assert.NotEqual(transport.Sent[0].Signature, transport.Sent[1].Signature);
        Assert.True(TestVerifier.Verify(transport.Host, transport.Sent[1].Body.ToArray(), transport.Sent[1].Signature).Valid);
    }

    [Fact]
    public async Task TheTimeWaitedBetweenTheAnswerAndTheSigningIsAddedToTheRelayTime()
    {
        // Every read of this clock is one second later than the one before: signing reads 1000, the answer
        // is read at 1001 and the retry is signed at 1002, so one second was waited.
        var transport = new FakeTransport().Answer(200, Skew).Answer(200, Accepted);
        var client = new RelayClient(TestData.IdentityA(), TestData.AppId, transport, new TickingClock(1000), new CountingRandom());

        await client.SendWithClockCorrectionAsync(client.CreateBackground(TestData.Ticket, TestData.Normal));

        Assert.Equal(1000, transport.Sent[0].Timestamp);
        Assert.Equal(5001, transport.Sent[1].Timestamp);
    }

    private sealed class TickingClock(long start) : IClock
    {
        private long _next = start;

        public long UnixSeconds() => _next++;
    }

    [Fact]
    public async Task ARelayTimeFurtherThan24HoursAwayIsIgnoredWithoutRetry()
    {
        (RelayClient client, FakeTransport transport, _) = Setup();
        transport.Answer(200, "{\"result\":\"clock_skew\",\"relay_time\":" + (1000 + 86401) + "}").Answer(200, Accepted);

        SendReport report = await client.SendWithClockCorrectionAsync(client.CreateBackground(TestData.Ticket, TestData.Normal));

        Assert.Equal(1, report.Attempts);
        Assert.Single(transport.Sent);
        Assert.Equal(new PushOutcome.ClockSkew(1000 + 86401), report.Outcome);
        Assert.Equal(new ServerAction.DoNotRetryRelayTimeIgnored(1000 + 86401), report.Action);
    }

    [Fact]
    public async Task ARelayTimeExactly24HoursAwayIsUsed()
    {
        (RelayClient client, FakeTransport transport, _) = Setup();
        transport.Answer(200, "{\"result\":\"clock_skew\",\"relay_time\":" + (1000 + 86400) + "}").Answer(200, Accepted);

        SendReport report = await client.SendWithClockCorrectionAsync(client.CreateBackground(TestData.Ticket, TestData.Normal));

        Assert.Equal(2, report.Attempts);
        Assert.Equal(1000 + 86400, transport.Sent[1].Timestamp);
    }

    [Fact]
    public async Task ASecondClockSkewIsFinalAndNothingIsSentAThirdTime()
    {
        (RelayClient client, FakeTransport transport, _) = Setup();
        transport.Answer(200, Skew).Answer(200, "{\"result\":\"clock_skew\",\"relay_time\":5001}").Answer(200, Accepted);

        SendReport report = await client.SendWithClockCorrectionAsync(client.CreateBackground(TestData.Ticket, TestData.Normal));

        Assert.Equal(2, report.Attempts);
        Assert.Equal(2, transport.Sent.Count);
        Assert.Equal(new PushOutcome.ClockSkew(5001), report.Outcome);
    }

    [Theory]
    [InlineData("{\"result\":\"accepted\"}")]
    [InlineData("{\"result\":\"rejected\",\"reason\":\"bad_body\"}")]
    [InlineData("{\"result\":\"rate_limited\",\"retry_after\":1}")]
    [InlineData("{\"result\":\"unavailable\",\"handed_off\":false}")]
    public async Task AnyOtherAnswerIsNotRetriedByTheCorrectionHelper(string answer)
    {
        (RelayClient client, FakeTransport transport, _) = Setup();
        transport.Answer(200, answer);

        SendReport report = await client.SendWithClockCorrectionAsync(client.CreateBackground(TestData.Ticket, TestData.Normal));

        Assert.Equal(1, report.Attempts);
        Assert.Single(transport.Sent);
    }

    [Fact]
    public async Task NoOffsetIsKeptAndTheNextRequestUsesTheLocalClock()
    {
        (RelayClient client, FakeTransport transport, _) = Setup();
        transport.Answer(200, Skew).Answer(200, Accepted).Answer(200, Accepted);

        await client.SendWithClockCorrectionAsync(client.CreateBackground(TestData.Ticket, TestData.Normal));
        await client.SendAsync(client.CreateBackground(TestData.Ticket, TestData.Normal));

        Assert.Equal(5000, transport.Sent[1].Timestamp);
        Assert.Equal(1000, transport.Sent[2].Timestamp);
    }

    [Fact]
    public async Task TheDefaultSendNeverCorrectsOrRetriesAClockSkew()
    {
        (RelayClient client, FakeTransport transport, _) = Setup();
        transport.Answer(200, Skew).Answer(200, Accepted);

        PushOutcome outcome = await client.SendAsync(client.CreateBackground(TestData.Ticket, TestData.Normal));

        Assert.Equal(new PushOutcome.ClockSkew(5000), outcome);
        Assert.Single(transport.Sent);
    }

    [Fact]
    public async Task TheRetryingSenderCorrectsOnlyThatOneRetryAndKeepsNoOffset()
    {
        var transport = new FakeTransport().Answer(200, Skew).Answer(200, "{\"result\":\"unavailable\",\"handed_off\":false}").Answer(200, Accepted);
        var clock = new FakeClock(1000);
        var client = new RelayClient(TestData.IdentityA(), TestData.AppId, transport, clock, new CountingRandom());
        var sender = new RetryingSender(client, clock, new FakeDelay(), new CountingRandom(), new RetryOptions { MaxAttempts = 4 });

        SendReport report = await sender.SendAsync(client.CreateBackground(TestData.Ticket, TestData.Normal));

        Assert.IsType<PushOutcome.Accepted>(report.Outcome);
        Assert.Equal(3, report.Attempts);
        Assert.Equal([1000L, 5000L, 1000L], transport.Sent.Select(s => s.Timestamp).ToArray());
    }

    [Fact]
    public async Task TheRetryingSenderIgnoresARelayTimeFurtherThan24HoursAway()
    {
        var transport = new FakeTransport().Answer(200, "{\"result\":\"clock_skew\",\"relay_time\":999999}").Answer(200, Accepted);
        var clock = new FakeClock(1000);
        var client = new RelayClient(TestData.IdentityA(), TestData.AppId, transport, clock, new CountingRandom());
        var sender = new RetryingSender(client, clock, new FakeDelay(), new CountingRandom());

        SendReport report = await sender.SendAsync(client.CreateBackground(TestData.Ticket, TestData.Normal));

        Assert.Equal(1, report.Attempts);
        Assert.Single(transport.Sent);
        Assert.Equal(new ServerAction.DoNotRetryRelayTimeIgnored(999999), report.Action);
    }

    [Fact]
    public async Task TheRetryingSenderAddsTheTimeWaitedToTheRelayTime()
    {
        var transport = new FakeTransport().Answer(200, Skew).Answer(200, Accepted);
        var clock = new TickingClock(1000);
        var client = new RelayClient(TestData.IdentityA(), TestData.AppId, transport, clock, new CountingRandom());
        var sender = new RetryingSender(client, clock, new FakeDelay(), new CountingRandom());

        await sender.SendAsync(client.CreateBackground(TestData.Ticket, TestData.Normal));

        // Signed at 1000, answer read at 1001, retry signed at 1002: relay_time plus the one second waited.
        Assert.Equal(1000, transport.Sent[0].Timestamp);
        Assert.Equal(5001, transport.Sent[1].Timestamp);
    }
}

/// <summary>The signed host: lower case, no default port (README section 6.1).</summary>
public class SignedHostTests
{
    [Theory]
    [InlineData("https://push.example.test", "push.example.test")]
    [InlineData("https://push.example.test/", "push.example.test")]
    [InlineData("https://push.example.test:443", "push.example.test")]
    [InlineData("https://push.example.test:443/", "push.example.test")]
    [InlineData("https://Push.Example.Test:443/", "push.example.test")]
    [InlineData("https://PUSH.EXAMPLE.TEST", "push.example.test")]
    [InlineData("https://push.example.test:8443", "push.example.test:8443")]
    [InlineData("https://Push.Example.Test:8443/x", "push.example.test:8443")]
    [InlineData("https://[::1]:443/", "[::1]")]
    [InlineData("https://[::1]:8443/", "[::1]:8443")]
    public void TheTransportNamesTheCanonicalHostWhateverSpellingTheAddressUses(string address, string expected)
    {
        using var http = new HttpClient();
        Assert.Equal(expected, new HttpRelayTransport(http, new Uri(address)).Host);
    }

    [Theory]
    [InlineData("Push.Example.Test")]
    [InlineData("push.example.test:443")]
    [InlineData("PUSH.EXAMPLE.TEST:443")]
    [InlineData("push.example.test:")]
    [InlineData("push.example.test:8443X")]
    public void ACustomTransportWithAHostInAnotherFormIsRefusedWithAClearMessage(string host)
    {
        RelayClient client = TestData.Client(new FakeTransport(host));
        PushRequest request = PushRequest.ForBackground(TestData.Ticket, TestData.Normal, "NSjm9jdBGmHpPHmC2NbhCg");

        InvalidOperationException ex = Assert.Throws<InvalidOperationException>(() => client.Sign(request));

        Assert.Contains("lower case", ex.Message, StringComparison.Ordinal);
        Assert.Contains("443", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("push.example.test")]
    [InlineData("push.example.test:8443")]
    [InlineData("push.example.test:4430")]
    [InlineData("[::1]")]
    [InlineData("[::1]:8443")]
    [InlineData("xn--bcher-kva.example")]
    public void TheCanonicalFormsAreSigned(string host)
    {
        RelayClient client = TestData.Client(new FakeTransport(host));
        SignedEnvelope signed = client.Sign(PushRequest.ForBackground(TestData.Ticket, TestData.Normal, "NSjm9jdBGmHpPHmC2NbhCg"));

        Assert.Equal(host, signed.Host);
        Assert.True(TestVerifier.Verify(host, signed.Body.ToArray(), signed.Signature).Valid);
    }

    [Theory]
    [InlineData("host_default_port_signed", "https://push.example.test:443/")]
    [InlineData("host_default_port_signed", "https://push.example.test/")]
    [InlineData("host_upper_case_signed", "https://PUSH.EXAMPLE.TEST/")]
    [InlineData("host_upper_case_signed", "https://Push.Example.Test:443")]
    public void TheLibraryNeverProducesTheSignatureInputOfTheVectorsThatMustNotVerify(string vectorName, string address)
    {
        using JsonDocument doc = Vectors.Load("signature.json");
        JsonElement vector = doc.RootElement.GetProperty("cases").EnumerateArray().Single(c => c.GetProperty("name").GetString() == vectorName);
        string relayHost = vector.GetProperty("host").GetString()!;
        Assert.False(vector.GetProperty("valid").GetBoolean());

        using var http = new HttpClient();
        var transport = new HttpRelayTransport(http, new Uri(address));
        var client = new RelayClient(TestData.IdentityA(), TestData.AppId, transport, new FakeClock(1795467000), new CountingRandom());
        SignedEnvelope signed = client.Sign(client.CreateBackground(TestData.Ticket, TestData.Normal));
        using ServerIdentity identity = TestData.IdentityA();
        Assert.True(Base64Url.TryDecodeExact(signed.Signature, 64, out byte[] signature));

        // The host of the signature input is the one the relay verifies against, and no other spelling of it.
        Assert.Equal(relayHost, signed.Host);
        Assert.True(Ed25519Primitive.Verify(signature, identity.PublicKey.Span, EnvelopeSerializer.SignatureInput(relayHost, signed.Body.ToArray())));
        foreach (string wrong in new[] { relayHost + ":443", relayHost.ToUpperInvariant(), relayHost.ToUpperInvariant() + ":443" })
        {
            Assert.False(Ed25519Primitive.Verify(signature, identity.PublicKey.Span, EnvelopeSerializer.SignatureInput(wrong, signed.Body.ToArray())), wrong);
        }

        // The vector's own signature is the one over a wrong spelling: it verifies for that spelling and not for the relay's host.
        byte[] vectorBody = Vectors.BodyBytes(vector);
        Assert.True(Base64Url.TryDecodeExact(vector.GetProperty("signature").GetString(), 64, out byte[] vectorSignature));
        string wrongHost = vectorName == "host_default_port_signed" ? relayHost + ":443" : relayHost.ToUpperInvariant();
        Assert.True(Ed25519Primitive.Verify(vectorSignature, identity.PublicKey.Span, EnvelopeSerializer.SignatureInput(wrongHost, vectorBody)));
        Assert.False(Ed25519Primitive.Verify(vectorSignature, identity.PublicKey.Span, EnvelopeSerializer.SignatureInput(relayHost, vectorBody)));
        Assert.NotEqual(EnvelopeSerializer.SignatureInput(wrongHost, vectorBody), EnvelopeSerializer.SignatureInput(signed.Host, vectorBody));
    }
}
