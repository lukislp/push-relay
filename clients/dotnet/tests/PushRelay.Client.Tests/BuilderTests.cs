using System.Text;
using System.Text.Json;
using PushRelay.Client.Core;

namespace PushRelay.Client.Tests;

public class IdentityTests
{
    [Fact]
    public void GenerateTakesExactlyThirtyTwoBytesFromTheRandomSourceAndRoundTripsThroughExport()
    {
        byte[] seed = Enumerable.Range(10, 32).Select(i => (byte)i).ToArray();
        var random = new ScriptedRandom(seed);
        using ServerIdentity generated = ServerIdentity.Generate(random);

        Assert.Equal([32], random.RequestedLengths);
        Assert.Equal(seed, generated.ExportPrivateKey());
        using ServerIdentity imported = ServerIdentity.FromPrivateKey(generated.ExportPrivateKey());
        Assert.Equal(generated.ServerId, imported.ServerId);
        Assert.Equal(43, generated.ServerId.Length);
        Assert.Equal(43, generated.PublicKeyBase64Url.Length);
    }

    [Fact]
    public void AShortReadWhileGeneratingAKeyIsAnErrorNotAWeakKey()
    {
        var random = new ScriptedRandom(new byte[16]);
        Assert.Throws<InvalidOperationException>(() => ServerIdentity.Generate(random));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    public void APrivateKeyOfTheWrongLengthIsRefused(int length)
    {
        Assert.Throws<ArgumentException>(() => ServerIdentity.FromPrivateKey(new byte[length]));
    }

    [Fact]
    public void DisposeWipesTheLibrariesCopyAndFurtherUseFails()
    {
        ServerIdentity identity = TestData.IdentityA();
        identity.Dispose();
        Assert.Throws<ObjectDisposedException>(identity.ExportPrivateKey);
        Assert.Throws<ObjectDisposedException>(() => identity.Sign([1, 2, 3]));
    }

    [Fact]
    public void SigningTheSameMessageTwiceGivesTheSameSignatureBecauseEd25519IsDeterministic()
    {
        using ServerIdentity identity = TestData.IdentityA();
        Assert.Equal(identity.Sign([1, 2, 3]), identity.Sign([1, 2, 3]));
        Assert.NotEqual(identity.Sign([1, 2, 3]), identity.Sign([1, 2, 4]));
    }
}

public class Base64UrlTests
{
    [Theory]
    [InlineData("AA")]
    [InlineData("AAA")]
    [InlineData("AAAA")]
    [InlineData("-_-_")]
    public void CanonicalStringsDecode(string text)
    {
        Assert.True(Base64Url.TryDecode(text, out byte[] bytes));
        Assert.Equal(text, Base64Url.Encode(bytes));
    }

    [Theory]
    [InlineData("")]
    [InlineData("A")]
    [InlineData("AB==")]
    [InlineData("AB")] // non-zero unused bits: one byte must have one spelling
    [InlineData("AAB")]
    [InlineData("a+b/")]
    [InlineData("AAAA\n")]
    [InlineData("AA AA")]
    [InlineData("AAA=")]
    [InlineData("ÄAAA")]
    public void NonCanonicalStringsAreRefused(string text)
    {
        Assert.False(Base64Url.TryDecode(text, out _));
    }

    [Fact]
    public void NullIsRefused()
    {
        Assert.False(Base64Url.TryDecode(null, out _));
    }
}

public class DeliveryAndValueTypeTests
{
    [Theory]
    [InlineData(-1)]
    [InlineData(604801)]
    public void TtlOutsideZeroToSevenDaysIsRefused(int ttl)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new Delivery(Urgency.Normal, ttl));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(604800)]
    public void TtlAtTheBoundsIsAccepted(int ttl)
    {
        Assert.Equal(ttl, new Delivery(Urgency.Critical, ttl).TtlSeconds);
    }

    [Fact]
    public void UrgencyIsRequiredAndMustBeKnown()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new Delivery((Urgency)99, 10));
    }

    [Theory]
    [InlineData("")]
    [InlineData("A")]
    [InlineData("AB==")]
    [InlineData("WxDiYPK0GbRxZ2z-ySRfSQ==")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")] // 33 bytes
    public void ACollapseValueMustBeStrictBase64UrlOfOneToThirtyTwoBytes(string collapse)
    {
        Assert.Throws<ArgumentException>(() => new Delivery(Urgency.Normal, 1, collapse));
    }

    [Fact]
    public void ACollapseValueOfThirtyTwoBytesIsAccepted()
    {
        Assert.NotNull(new Delivery(Urgency.Normal, 1, Base64Url.Encode(new byte[32])).Collapse);
    }

    [Theory]
    [InlineData("")]
    [InlineData("t2.k1.AAAA")]
    [InlineData("t1..AAAA")]
    [InlineData("t1.k1.")]
    [InlineData("t1.k1.AA=A")]
    [InlineData("t1.k.with.dot.AAAA")]
    [InlineData("t1.abcdefghijklmnopq.AAAA")] // kid of 17 characters
    public void AMalformedTicketIsRefused(string ticket)
    {
        Assert.Throws<ArgumentException>(() => Ticket.Parse(ticket));
        Assert.False(Ticket.TryParse(ticket, out _));
    }

    [Fact]
    public void ATicketLongerThan2048CharactersIsRefused()
    {
        Assert.Throws<ArgumentException>(() => Ticket.Parse("t1.k1." + new string('A', 2048)));
        Assert.NotNull(Ticket.Parse("t1.k1." + new string('A', 2048 - 6)));
    }

    [Theory]
    [InlineData("")]
    [InlineData("has.dot")]
    [InlineData("0123456789012345678901234567890123")]
    public void AContentKeyIdMustFollowItsSyntax(string kid)
    {
        Assert.Throws<ArgumentException>(() => ContentKey.Create(kid, new byte[32]));
    }

    [Fact]
    public void AContentKeyIsExactlyThirtyTwoBytes()
    {
        Assert.Throws<ArgumentException>(() => ContentKey.Create("c1", new byte[16]));
        Assert.Throws<ArgumentException>(() => ContentKey.Create("c1", new byte[33]));
    }

    [Fact]
    public void ADeviceReferenceIsBase64UrlOfThirtyTwoBytes()
    {
        Assert.Equal(43, DeviceRef.Parse(Base64Url.Encode(new byte[32])).Value.Length);
        Assert.Throws<ArgumentException>(() => DeviceRef.Parse("short"));
    }
}

public class AlertBuilderTests
{
    private static readonly Delivery Delivery = TestData.Normal;

    [Fact]
    public void AnAlertDrawsTheIdFirstAndThenExactlyOneNonce()
    {
        var random = new CountingRandom();
        RelayClient client = TestData.Client(new FakeTransport(), random);
        using ContentKey key = TestData.Key();

        PushRequest request = client.CreateAlert(TestData.Ticket, key, new AlertContent("Hi", "There"), Delivery);

        Assert.Equal([16, 12], random.RequestedLengths);
        Assert.Equal(PushType.Alert, request.Type);
        Assert.Equal(22, request.Id.Length);
    }

    [Fact]
    public void TheAlertBodyCarriesKidEAndOptionalGroupInFixedOrder()
    {
        RelayClient client = TestData.Client(new FakeTransport());
        using ContentKey key = TestData.Key("c7");
        string group = Base64Url.Encode(new byte[] { 1, 2, 3, 4 });

        SignedEnvelope signed = client.Sign(client.CreateAlert(TestData.Ticket, key, new AlertContent("T", "B"), Delivery, group), 1795467000);

        using JsonDocument doc = JsonDocument.Parse(signed.Body);
        JsonElement body = doc.RootElement.GetProperty("body");
        Assert.Equal(["e", "group", "kid"], body.EnumerateObject().Select(p => p.Name).ToArray());
        Assert.Equal("c7", body.GetProperty("kid").GetString());
        Assert.Equal(group, body.GetProperty("group").GetString());
    }

    [Fact]
    public void TheEnvelopeMembersAreInTheFixedOrderWithoutByteOrderMarkOrWhiteSpace()
    {
        RelayClient client = TestData.Client(new FakeTransport());
        SignedEnvelope signed = client.Sign(client.CreateBackground(TestData.Ticket, new Delivery(Urgency.TimeSensitive, 60, Base64Url.Encode(new byte[8]))), 1795467000);

        string text = Encoding.UTF8.GetString(signed.Body.Span);
        Assert.False(signed.Body.Span.StartsWith(Encoding.UTF8.GetPreamble()));
        Assert.DoesNotContain(' ', text);
        Assert.DoesNotContain('\n', text);
        using JsonDocument doc = JsonDocument.Parse(signed.Body);
        Assert.Equal(["app", "body", "delivery", "id", "pub", "ticket", "ts", "type", "v"], doc.RootElement.EnumerateObject().Select(p => p.Name).ToArray());
        Assert.Equal(["collapse", "ttl", "urgency"], doc.RootElement.GetProperty("delivery").EnumerateObject().Select(p => p.Name).ToArray());
        Assert.Equal(JsonValueKind.Number, doc.RootElement.GetProperty("ts").ValueKind);
        Assert.Equal(ScanStatus.Ok, JsonScanner.Scan(signed.Body.Span, 16, false));
        Assert.Contains("\"body\":{}", text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("")]
    [InlineData("A")]
    [InlineData("AAAA==")]
    public void AGroupMustBeStrictOpaqueBase64Url(string group)
    {
        RelayClient client = TestData.Client(new FakeTransport());
        using ContentKey key = TestData.Key();
        Assert.Throws<ArgumentException>(() => client.CreateAlert(TestData.Ticket, key, new AlertContent("a", "b"), Delivery, group));
    }

    [Fact]
    public void ContentWhosePaddedPlaintextExceeds2560BytesIsRefused()
    {
        RelayClient client = TestData.Client(new FakeTransport());
        using ContentKey key = TestData.Key();
        Assert.Throws<ArgumentException>(() => client.CreateAlert(TestData.Ticket, key, new AlertContent("t", new string('x', 2600)), Delivery));
    }

    [Fact]
    public void AnUnpairedSurrogateInTheContentIsRefusedNotRepaired()
    {
        RelayClient client = TestData.Client(new FakeTransport());
        using ContentKey key = TestData.Key();
        Assert.Throws<ArgumentException>(() => client.CreateAlert(TestData.Ticket, key, new AlertContent("t", "bad \ud800 text"), Delivery));
    }

    [Theory]
    [InlineData(1, 256)]
    [InlineData(150, 256)]
    [InlineData(300, 512)]
    public void TheContentIsPaddedToTheNextMultipleOf256Bytes(int bodyLength, int paddedLength)
    {
        RelayClient client = TestData.Client(new FakeTransport());
        using ContentKey key = TestData.Key();
        PushRequest request = client.CreateAlert(TestData.Ticket, key, new AlertContent("t", new string('x', bodyLength)), Delivery);
        SignedEnvelope signed = client.Sign(request, 1795467000);
        using JsonDocument doc = JsonDocument.Parse(signed.Body);
        Base64Url.TryDecode(doc.RootElement.GetProperty("body").GetProperty("e").GetString(), out byte[] blob);
        Assert.Equal(12 + paddedLength + 16, blob.Length);
    }

    [Fact]
    public void TheContentRoundTripsIncludingQuotesControlCharactersAndNonAscii()
    {
        var random = new CountingRandom();
        using ContentKey key = TestData.Key();
        var content = new AlertContent("Gr\u00fc\u00dfe \"x\" \\ \u2600", "line1\nline2\t\u0001");
        string id = Base64Url.Encode(new byte[16]);

        string e = AlertContentCipher.Encrypt(key, TestData.AppId, id, content, random);
        DecryptedAlert? back = AlertContentCipher.TryDecrypt(key, TestData.AppId, PushType.Alert, e);

        Assert.NotNull(back);
        Assert.Equal(content.Title, back.Title);
        Assert.Equal(content.Body, back.Body);
        Assert.Equal(id, back.Id);
    }

    [Fact]
    public void DecryptionWithAnotherKeyIdOrAppFailsBecauseTheyAreBoundIntoTheAad()
    {
        using ContentKey key = TestData.Key("c1");
        string e = AlertContentCipher.Encrypt(key, TestData.AppId, Base64Url.Encode(new byte[16]), new AlertContent("a", "b"), new CountingRandom());
        using ContentKey sameBytesOtherKid = ContentKey.Create("c2", key.ExportKey());
        Assert.Null(AlertContentCipher.TryDecrypt(sameBytesOtherKid, TestData.AppId, PushType.Alert, e));
        Assert.Null(AlertContentCipher.TryDecrypt(key, "other-app", PushType.Alert, e));
        Assert.Null(AlertContentCipher.TryDecrypt(key, TestData.AppId, PushType.Background, e));
        Assert.NotNull(AlertContentCipher.TryDecrypt(key, TestData.AppId, PushType.Alert, e));
    }

    [Theory]
    [InlineData("")]
    [InlineData("AAAA")]
    [InlineData("AA==")]
    public void ADecryptionInputOfTheWrongShapeIsNullNotAnException(string e)
    {
        using ContentKey key = TestData.Key();
        Assert.Null(AlertContentCipher.TryDecrypt(key, TestData.AppId, PushType.Alert, e));
    }
}

public class LiveActivityBuilderTests
{
    private const string Token = "661430aa6d0a5dc274381ec0af290113115e2efccc6ee7239e85dad918dafeff";
    private const string Id = "NSjm9jdBGmHpPHmC2NbhCg";

    private static SignedEnvelope Sign(LiveActivityPush push, long ts = 1795467000)
    {
        RelayClient client = TestData.Client(new FakeTransport());
        return client.Sign(PushRequest.ForLiveActivity(TestData.Ticket, push, TestData.Normal, Id), ts);
    }

    private static JsonElement BodyOf(SignedEnvelope signed, out JsonDocument doc)
    {
        doc = JsonDocument.Parse(signed.Body);
        return doc.RootElement.GetProperty("body");
    }

    [Fact]
    public void StateIsEmbeddedCompactWithTheCallersMemberOrderAndNumberSpelling()
    {
        SignedEnvelope signed = Sign(LiveActivityPush.Update(Token, "{ \"z\" : 1.50,\n \"a\": [ 1 , 2 ], \"label\": \"M\u00e4her \\u00e4\" }"));
        string text = Encoding.UTF8.GetString(signed.Body.Span);
        Assert.Contains("\"state\":{\"z\":1.50,\"a\":[1,2],\"label\":\"M\u00e4her \\u00e4\"}", text, StringComparison.Ordinal);
    }

    [Fact]
    public void TheBodyMembersAreInAlphabeticalOrderAndOptionalOnesAreAbsentWhenNotGiven()
    {
        JsonElement body = BodyOf(Sign(LiveActivityPush.End(Token, "{\"p\":1}")), out JsonDocument doc);
        using (doc)
        {
            Assert.Equal(["event", "state", "token"], body.EnumerateObject().Select(p => p.Name).ToArray());
        }

        JsonElement full = BodyOf(
            Sign(LiveActivityPush.Start(Token, "{\"p\":1}", "{\"k\":\"v\"}", 1795467600, 1795470600, new LiveActivityAlert("progress.milestone", [50, 1.5, 0, -0.0]))),
            out JsonDocument doc2);
        using (doc2)
        {
            Assert.Equal(["alert", "attributes", "dismiss_at", "event", "stale_at", "state", "token"], full.EnumerateObject().Select(p => p.Name).ToArray());
            Assert.Equal("[50,1.5,0,0]", full.GetProperty("alert").GetProperty("args").GetRawText());
        }
    }

    [Theory]
    [InlineData("{\"a\":1,\"a\":2}")]
    [InlineData("{\"a\":null}")]
    [InlineData("[1]")]
    [InlineData("\"s\"")]
    [InlineData("{\"a\":1} {}")]
    [InlineData("{\"a\":1,}")]
    [InlineData("{\"a\":-0}")]
    [InlineData("{\"a\":9007199254740993}")]
    [InlineData("{\"a\":01}")]
    [InlineData("{\"a\":NaN}")]
    [InlineData("")]
    public void AStateThatBreaksTheStrictJsonRulesIsRefused(string state)
    {
        Assert.Throws<ArgumentException>(() => Sign(LiveActivityPush.Update(Token, state)));
    }

    [Fact]
    public void AnUnpairedSurrogateInTheStateIsRefusedNotRepaired()
    {
        string state = "{\"a\":\"" + (char)0xD800 + "\"}";
        Assert.Throws<ArgumentException>(() => Sign(LiveActivityPush.Update(Token, state)));
    }

    [Fact]
    public void DuplicateKeysAreDetectedAfterUnescaping()
    {
        Assert.Throws<ArgumentException>(() => Sign(LiveActivityPush.Update(Token, "{\"a\":1,\"\\u0061\":2}")));
    }

    [Fact]
    public void AStateNestedDeeperThanTheLimitIsRefused()
    {
        // README section 1, rule 6 and 6.3: the whole envelope has at most 16 levels and the state sits at
        // level 2, so a value in it may reach level 16: 14 levels below the state object itself.
        string deep = string.Concat(Enumerable.Repeat("{\"a\":", 15)) + "1" + new string('}', 15);
        Assert.Throws<ArgumentException>(() => Sign(LiveActivityPush.Update(Token, deep)));
        string ok = string.Concat(Enumerable.Repeat("{\"a\":", 14)) + "1" + new string('}', 14);
        SignedEnvelope signed = Sign(LiveActivityPush.Update(Token, ok));
        Assert.Equal(ScanStatus.Ok, JsonScanner.Scan(signed.Body.Span, 16, allowNull: false));
        Assert.Equal(ScanStatus.Malformed, JsonScanner.Scan(signed.Body.Span, 15, allowNull: false));
    }

    [Fact]
    public void AnIntegerAtTwoToThe53IsAcceptedAndOneBeyondIsNot()
    {
        Assert.NotNull(Sign(LiveActivityPush.Update(Token, "{\"a\":9007199254740992,\"b\":-9007199254740992}")));
        Assert.Throws<ArgumentException>(() => Sign(LiveActivityPush.Update(Token, "{\"a\":-9007199254740993}")));
    }

    [Theory]
    [InlineData("zz")]
    [InlineData("0102030405060708090a0b0c0d0e0f")] // 15 bytes
    [InlineData("0102030405060708090a0b0c0d0e0f1")] // odd
    public void ATokenThatIsNotHexOfSixteenToOneHundredTwentyEightBytesIsRefused(string token)
    {
        Assert.Throws<ArgumentException>(() => Sign(LiveActivityPush.Update(token, "{}")));
    }

    [Theory]
    [InlineData("progress milestone")]
    [InlineData("")]
    public void AnAlertKeyWithTheWrongSyntaxIsRefused(string key)
    {
        Assert.Throws<ArgumentException>(() => Sign(LiveActivityPush.Update(Token, "{}", alert: new LiveActivityAlert(key, []))));
    }

    [Fact]
    public void AlertArgumentsMustBeFiniteAndAtMostEight()
    {
        Assert.Throws<ArgumentException>(() => Sign(LiveActivityPush.Update(Token, "{}", alert: new LiveActivityAlert("k", [double.NaN]))));
        Assert.Throws<ArgumentException>(() => Sign(LiveActivityPush.Update(Token, "{}", alert: new LiveActivityAlert("k", [double.PositiveInfinity]))));
        Assert.Throws<ArgumentException>(() => Sign(LiveActivityPush.Update(Token, "{}", alert: new LiveActivityAlert("k", new double[9]))));
        Assert.NotNull(Sign(LiveActivityPush.Update(Token, "{}", alert: new LiveActivityAlert("k", new double[8]))));
    }

    [Fact]
    public void StaleAtAndDismissAtMustLieInsideTheWindowAroundTs()
    {
        long ts = 1795467000;
        Assert.NotNull(Sign(LiveActivityPush.Update(Token, "{}", ts - 86400, ts + 2592000), ts));
        Assert.Throws<ArgumentException>(() => Sign(LiveActivityPush.Update(Token, "{}", ts - 86401), ts));
        Assert.Throws<ArgumentException>(() => Sign(LiveActivityPush.Update(Token, "{}", null, ts + 2592001), ts));
    }
}

public class SigningTests
{
    [Fact]
    public void TheSignatureCoversTheDomainPrefixTheHostAndTheExactBodyBytes()
    {
        var transport = new FakeTransport("push.example.test:8443");
        RelayClient client = TestData.Client(transport);
        SignedEnvelope signed = client.Sign(client.CreateBackground(TestData.Ticket, TestData.Normal), 1795467000);

        Assert.Equal("push.example.test:8443", signed.Host);
        Assert.True(Base64Url.TryDecodeExact(signed.Signature, 64, out byte[] signature));
        using ServerIdentity identity = TestData.IdentityA();
        byte[] expectedInput = Encoding.ASCII.GetBytes("relay.v1\npush.example.test:8443\n").Concat(signed.Body.ToArray()).ToArray();
        Assert.True(Ed25519Primitive.Verify(signature, identity.PublicKey.Span, expectedInput));
        Assert.False(Ed25519Primitive.Verify(signature, identity.PublicKey.Span, Encoding.ASCII.GetBytes("relay.v1\nother.example.test\n").Concat(signed.Body.ToArray()).ToArray()));
    }

    [Fact]
    public void TheTimestampComesFromTheInjectedClockUnlessGiven()
    {
        RelayClient client = TestData.Client(new FakeTransport(), now: 1795467123);
        PushRequest request = client.CreateBackground(TestData.Ticket, TestData.Normal);
        Assert.Equal(1795467123, client.Sign(request).Timestamp);
        Assert.Equal(42, client.Sign(request, 42).Timestamp);
        Assert.Throws<ArgumentOutOfRangeException>(() => client.Sign(request, -1));
        Assert.Throws<ArgumentOutOfRangeException>(() => client.Sign(request, Limits.MaxSafeInteger + 1));
    }

    [Fact]
    public void SigningAgainWithAnotherTimestampKeepsIdAndTheCiphertext()
    {
        RelayClient client = TestData.Client(new FakeTransport());
        using ContentKey key = TestData.Key();
        PushRequest request = client.CreateAlert(TestData.Ticket, key, new AlertContent("a", "b"), TestData.Normal);

        SignedEnvelope first = client.Sign(request, 100);
        SignedEnvelope second = client.Sign(request, 200);

        using JsonDocument a = JsonDocument.Parse(first.Body);
        using JsonDocument b = JsonDocument.Parse(second.Body);
        Assert.Equal(a.RootElement.GetProperty("id").GetString(), b.RootElement.GetProperty("id").GetString());
        Assert.Equal(a.RootElement.GetProperty("body").GetProperty("e").GetString(), b.RootElement.GetProperty("body").GetProperty("e").GetString());
        Assert.NotEqual(first.Signature, second.Signature);
    }

    [Theory]
    [InlineData("push.example.test\nx")]
    [InlineData("push example")]
    [InlineData("")]
    public void AHostThatCouldContainTheDelimiterIsRefused(string host)
    {
        RelayClient client = TestData.Client(new FakeTransport(host));
        PushRequest request = PushRequest.ForBackground(TestData.Ticket, TestData.Normal, "NSjm9jdBGmHpPHmC2NbhCg");
        Assert.Throws<InvalidOperationException>(() => client.Sign(request));
    }

    [Fact]
    public async Task AnEnvelopeSignedForAnotherHostIsNotSent()
    {
        var transportA = new FakeTransport("a.example.test");
        RelayClient clientA = TestData.Client(transportA);
        SignedEnvelope signedForA = clientA.Sign(clientA.CreateBackground(TestData.Ticket, TestData.Normal));
        RelayClient clientB = TestData.Client(new FakeTransport("b.example.test"));
        await Assert.ThrowsAsync<ArgumentException>(() => clientB.SendAsync(signedForA));
    }

    [Fact]
    public void ConstructorsRefuseAnInvalidAppId()
    {
        using ServerIdentity identity = TestData.IdentityA();
        foreach (string app in new[] { "", "-x", "Upper", "has space", new string('a', 64) })
        {
            Assert.Throws<ArgumentException>(() => new RelayClient(identity, app, new FakeTransport(), new FakeClock(1), new CountingRandom()));
        }
    }
}

public class ResultParsingTests
{
    public static TheoryData<string, Type> ValidShapes => new()
    {
        { "{\"result\":\"accepted\"}", typeof(PushOutcome.Accepted) },
        { "{\"result\":\"token_invalid\"}", typeof(PushOutcome.TokenInvalid) },
        { "{\"result\":\"ticket_expired\"}", typeof(PushOutcome.TicketExpired) },
        { "{\"result\":\"ticket_invalid\"}", typeof(PushOutcome.TicketInvalid) },
        { "{\"result\":\"rejected\",\"reason\":\"bad_body\"}", typeof(PushOutcome.Rejected) },
        { "{\"reason\":\"too_large\",\"result\":\"rejected\"}", typeof(PushOutcome.Rejected) },
        { "{\"result\":\"clock_skew\",\"relay_time\":1795467121}", typeof(PushOutcome.ClockSkew) },
        { "{\"result\":\"rate_limited\",\"retry_after\":0}", typeof(PushOutcome.RateLimited) },
        { "{\"result\":\"rate_limited\",\"retry_after\":30}", typeof(PushOutcome.RateLimited) },
        { "{\"result\":\"unavailable\",\"handed_off\":true}", typeof(PushOutcome.Unavailable) },
        { "{\"result\":\"unavailable\",\"handed_off\":false}", typeof(PushOutcome.Unavailable) },
        { " {\"result\" : \"accepted\"} \n", typeof(PushOutcome.Accepted) },
    };

    [Theory]
    [MemberData(nameof(ValidShapes))]
    public void EveryResultShapeOfTheSchemaParsesToItsCase(string json, Type expected)
    {
        Assert.True(ResultParser.TryParse(Encoding.UTF8.GetBytes(json), out PushOutcome outcome));
        Assert.IsType(expected, outcome);
    }

    [Fact]
    public void EveryReasonOfTheVocabularyParsesAndRoundTrips()
    {
        foreach (RejectReason reason in Enum.GetValues<RejectReason>())
        {
            string json = "{\"result\":\"rejected\",\"reason\":\"" + ResultParser.WireName(reason) + "\"}";
            Assert.True(ResultParser.TryParse(Encoding.UTF8.GetBytes(json), out PushOutcome outcome));
            Assert.Equal(new PushOutcome.Rejected(reason), outcome);
        }

        // The 24 reasons of README section 7.1 (the last four are those of a registration).
        Assert.Equal(24, Enum.GetValues<RejectReason>().Length);
    }

    [Fact]
    public void ValuesAreCarried()
    {
        Assert.True(ResultParser.TryParse("{\"result\":\"clock_skew\",\"relay_time\":1795467121}"u8, out PushOutcome skew));
        Assert.Equal(new PushOutcome.ClockSkew(1795467121), skew);
        Assert.True(ResultParser.TryParse("{\"result\":\"rate_limited\",\"retry_after\":17}"u8, out PushOutcome limited));
        Assert.Equal(new PushOutcome.RateLimited(17), limited);
        Assert.True(ResultParser.TryParse("{\"result\":\"unavailable\",\"handed_off\":true}"u8, out PushOutcome unavailable));
        Assert.Equal(new PushOutcome.Unavailable(true), unavailable);
    }

    [Theory]
    [InlineData("")]
    [InlineData("[]")]
    [InlineData("null")]
    [InlineData("{}")]
    [InlineData("{\"result\":\"accepted\"} x")]
    [InlineData("{\"result\":\"accepted\"}{\"result\":\"accepted\"}")]
    [InlineData("{\"result\":\"accepted\",\"result\":\"accepted\"}")]
    [InlineData("{\"result\":\"accepted\",\"extra\":1}")]
    [InlineData("{\"Result\":\"accepted\"}")]
    [InlineData("{\"result\":\"Accepted\"}")]
    [InlineData("{\"result\":\"nope\"}")]
    [InlineData("{\"result\":null}")]
    [InlineData("{\"result\":\"accepted\",\"reason\":null}")]
    [InlineData("{\"result\":\"rejected\"}")]
    [InlineData("{\"result\":\"rejected\",\"reason\":\"made_up\"}")]
    [InlineData("{\"result\":\"rejected\",\"reason\":\"Bad_Body\"}")]
    [InlineData("{\"result\":\"rejected\",\"reason\":1}")]
    [InlineData("{\"result\":\"accepted\",\"reason\":\"bad_body\"}")]
    [InlineData("{\"result\":\"clock_skew\"}")]
    [InlineData("{\"result\":\"clock_skew\",\"relay_time\":1.0}")]
    [InlineData("{\"result\":\"clock_skew\",\"relay_time\":1e9}")]
    [InlineData("{\"result\":\"clock_skew\",\"relay_time\":\"1\"}")]
    [InlineData("{\"result\":\"clock_skew\",\"relay_time\":-0}")]
    [InlineData("{\"result\":\"clock_skew\",\"relay_time\":9007199254740993}")]
    [InlineData("{\"result\":\"clock_skew\",\"relay_time\":01}")]
    [InlineData("{\"result\":\"rate_limited\",\"retry_after\":-1}")]
    [InlineData("{\"result\":\"rate_limited\",\"retry_after\":1.5}")]
    [InlineData("{\"result\":\"unavailable\"}")]
    [InlineData("{\"result\":\"unavailable\",\"handed_off\":\"true\"}")]
    [InlineData("{\"result\":\"unavailable\",\"handed_off\":1}")]
    [InlineData("{\"result\":{\"x\":1}}")]
    [InlineData("{\"result\":[\"accepted\"]}")]
    [InlineData("{\"result\":\"accepted\",}")]
    [InlineData("// c\n{\"result\":\"accepted\"}")]
    public void AnythingThatIsNotExactlyOneOfTheEightShapesIsNoResult(string json)
    {
        Assert.False(ResultParser.TryParse(Encoding.UTF8.GetBytes(json), out _));
    }

    [Fact]
    public void ABomInvalidUtf8AndDeepNestingAreNoResult()
    {
        Assert.False(ResultParser.TryParse([0xEF, 0xBB, 0xBF, .. "{\"result\":\"accepted\"}"u8], out _));
        Assert.False(ResultParser.TryParse([.. "{\"result\":\"accepted\",\"x\":\""u8, 0xFF, .. "\"}"u8], out _));
        Assert.False(ResultParser.TryParse(Encoding.UTF8.GetBytes("{\"result\":\"accepted\",\"x\":" + new string('[', 40) + new string(']', 40) + "}"), out _));
    }

    [Fact]
    public void EscapedMemberNamesAreComparedAfterUnescapingSoADuplicateIsStillADuplicate()
    {
        Assert.False(ResultParser.TryParse("{\"result\":\"accepted\",\"\\u0072esult\":\"accepted\"}"u8, out _));
    }
}
