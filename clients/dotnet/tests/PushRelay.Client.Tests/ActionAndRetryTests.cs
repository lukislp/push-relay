using System.Text;

namespace PushRelay.Client.Tests;

public class ServerActionMappingTests
{
    public static TheoryData<PushOutcome, PushType, ServerAction> Table()
    {
        var data = new TheoryData<PushOutcome, PushType, ServerAction>();
        foreach (PushType type in Enum.GetValues<PushType>())
        {
            data.Add(new PushOutcome.Accepted(), type, new ServerAction.None());
            data.Add(new PushOutcome.TokenInvalid(), type, new ServerAction.DeleteTicketAndContentKey());
            data.Add(new PushOutcome.TicketExpired(), type, new ServerAction.KeepRowAwaitRenewal());
            data.Add(new PushOutcome.TicketInvalid(), type, new ServerAction.DeleteTicketAwaitReRegistration());
            data.Add(new PushOutcome.ClockSkew(77), type, new ServerAction.FixClockAndRetryOnce(77));
            data.Add(new PushOutcome.RateLimited(12), type, new ServerAction.RetryAfter(12));
            data.Add(new PushOutcome.Unavailable(false), type, new ServerAction.RetryWithBackoff());
            foreach (RejectReason reason in Enum.GetValues<RejectReason>())
            {
                data.Add(new PushOutcome.Rejected(reason), type, new ServerAction.DoNotRetry(reason));
            }
        }

        // Uncertain hand-off (README section 7.2): an alert is never retried, the idempotent types may be.
        ServerAction alertStop = new ServerAction.DoNotRetryMayBeDelivered();
        ServerAction retry = new ServerAction.RetryWithBackoff();
        data.Add(new PushOutcome.Unavailable(true), PushType.Alert, alertStop);
        data.Add(new PushOutcome.Unavailable(true), PushType.Background, retry);
        data.Add(new PushOutcome.Unavailable(true), PushType.LiveActivity, retry);
        foreach (NoAnswerCause cause in Enum.GetValues<NoAnswerCause>())
        {
            data.Add(new PushOutcome.NoAnswer(cause), PushType.Alert, alertStop);
            data.Add(new PushOutcome.NoAnswer(cause, 503), PushType.Background, retry);
            data.Add(new PushOutcome.NoAnswer(cause, 429), PushType.LiveActivity, retry);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Table))]
    public void EachOutcomeMapsToTheActionOfTheContractsTable(PushOutcome outcome, PushType type, ServerAction expected)
    {
        Assert.Equal(expected, ServerActions.For(outcome, type));
    }

    [Fact]
    public void TheTableCoversEveryCaseOfTheClosedOutcomeType()
    {
        Type[] cases = typeof(PushOutcome).GetNestedTypes().Where(t => t.IsSubclassOf(typeof(PushOutcome))).ToArray();
        Assert.Equal(9, cases.Length);
        HashSet<Type> covered = Table().Select(row => ((PushOutcome)row[0]).GetType()).ToHashSet();
        Assert.True(cases.ToHashSet().SetEquals(covered));
    }

    [Fact]
    public void EveryActionCaseIsProducedBySomeOutcome()
    {
        Type[] actions = typeof(ServerAction).GetNestedTypes().Where(t => t.IsSubclassOf(typeof(ServerAction))).ToArray();
        HashSet<Type> produced = Table().Select(row => ((ServerAction)row[2]).GetType()).ToHashSet();

        // DoNotRetryRelayTimeIgnored needs the local clock, so only the clock-aware senders produce it
        // (tests: ClockCorrectionTests); the pure function never does.
        Assert.Equal(actions.Length - 1, produced.Count);
        Assert.DoesNotContain(typeof(ServerAction.DoNotRetryRelayTimeIgnored), produced);
    }

    [Fact]
    public void NoOutsideCodeCanAddACaseToTheClosedTypes()
    {
        Assert.All(new[] { typeof(PushOutcome), typeof(ServerAction), typeof(RetryDecision) }, t =>
            Assert.DoesNotContain(t.GetConstructors(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance), c => c.IsPublic || c.IsFamily));
    }

    [Fact]
    public void ANullOutcomeIsAnArgumentError()
    {
        Assert.Throws<ArgumentNullException>(() => ServerActions.For(null!, PushType.Alert));
    }
}

public class RetryPolicyTests
{
    private static readonly RetryOptions Options = new() { MaxAttempts = 4, BaseDelay = TimeSpan.FromSeconds(2), MaxDelay = TimeSpan.FromSeconds(10), MaxRetryAfter = TimeSpan.FromSeconds(60) };

    private static RetryDecision Decide(PushOutcome o, PushType t, int attempts = 1, bool clockRetried = false, double jitter = 1.0)
        => RetryPolicy.Decide(o, t, attempts, clockRetried, Options, jitter);

    [Theory]
    [InlineData(PushType.Alert)]
    [InlineData(PushType.Background)]
    [InlineData(PushType.LiveActivity)]
    public void NeverRetryAnswersWhoseRepetitionGivesTheSameAnswer(PushType type)
    {
        Assert.IsType<RetryDecision.GiveUp>(Decide(new PushOutcome.Accepted(), type));
        Assert.IsType<RetryDecision.GiveUp>(Decide(new PushOutcome.Rejected(RejectReason.BadBody), type));
        Assert.IsType<RetryDecision.GiveUp>(Decide(new PushOutcome.TicketInvalid(), type));
        Assert.IsType<RetryDecision.GiveUp>(Decide(new PushOutcome.TicketExpired(), type));
        Assert.IsType<RetryDecision.GiveUp>(Decide(new PushOutcome.TokenInvalid(), type));
    }

    [Theory]
    [InlineData(PushType.Alert)]
    [InlineData(PushType.Background)]
    public void ClockSkewIsRetriedOnceWithTheRelayTimeAndNeverTwice(PushType type)
    {
        Assert.Equal(new RetryDecision.RetryWithRelayTime(500), Decide(new PushOutcome.ClockSkew(500), type));
        Assert.IsType<RetryDecision.GiveUp>(Decide(new PushOutcome.ClockSkew(500), type, 2, clockRetried: true));
    }

    [Fact]
    public void RateLimitedWaitsExactlyRetryAfterUnlessItIsLongerThanTheCap()
    {
        Assert.Equal(new RetryDecision.RetryAfterDelay(TimeSpan.FromSeconds(7)), Decide(new PushOutcome.RateLimited(7), PushType.Alert));
        Assert.Equal(new RetryDecision.RetryAfterDelay(TimeSpan.Zero), Decide(new PushOutcome.RateLimited(0), PushType.Alert));
        Assert.Equal(new RetryDecision.RetryAfterDelay(TimeSpan.FromSeconds(60)), Decide(new PushOutcome.RateLimited(60), PushType.Alert));
        Assert.IsType<RetryDecision.GiveUp>(Decide(new PushOutcome.RateLimited(61), PushType.Alert));
    }

    [Theory]
    [InlineData(PushType.Alert)]
    [InlineData(PushType.Background)]
    [InlineData(PushType.LiveActivity)]
    public void UnavailableNotHandedOffIsRetriedWithExponentialBackoffForEveryType(PushType type)
    {
        Assert.Equal(new RetryDecision.RetryAfterDelay(TimeSpan.FromSeconds(2)), Decide(new PushOutcome.Unavailable(false), type, 1));
        Assert.Equal(new RetryDecision.RetryAfterDelay(TimeSpan.FromSeconds(4)), Decide(new PushOutcome.Unavailable(false), type, 2));
        Assert.Equal(new RetryDecision.RetryAfterDelay(TimeSpan.FromSeconds(8)), Decide(new PushOutcome.Unavailable(false), type, 3));
    }

    [Fact]
    public void BackoffIsCappedAndJitterSpreadsItFromHalfToFull()
    {
        var options = new RetryOptions { MaxAttempts = 50, BaseDelay = TimeSpan.FromSeconds(2), MaxDelay = TimeSpan.FromSeconds(10) };
        Assert.Equal(new RetryDecision.RetryAfterDelay(TimeSpan.FromSeconds(10)), RetryPolicy.Decide(new PushOutcome.Unavailable(false), PushType.Alert, 30, false, options, 1.0));
        Assert.Equal(new RetryDecision.RetryAfterDelay(TimeSpan.FromSeconds(5)), RetryPolicy.Decide(new PushOutcome.Unavailable(false), PushType.Alert, 30, false, options, 0.0));
    }

    [Fact]
    public void AnAlertWhoseHandOffIsUncertainIsNeverRetried()
    {
        Assert.IsType<RetryDecision.GiveUp>(Decide(new PushOutcome.Unavailable(true), PushType.Alert));
        foreach (NoAnswerCause cause in Enum.GetValues<NoAnswerCause>())
        {
            Assert.IsType<RetryDecision.GiveUp>(Decide(new PushOutcome.NoAnswer(cause), PushType.Alert));
            Assert.IsType<RetryDecision.GiveUp>(Decide(new PushOutcome.NoAnswer(cause, 429), PushType.Alert));
        }
    }

    [Theory]
    [InlineData(PushType.Background)]
    [InlineData(PushType.LiveActivity)]
    public void IdempotentPushesWithUncertainHandOffMayBeRetriedWithBackoff(PushType type)
    {
        Assert.IsType<RetryDecision.RetryAfterDelay>(Decide(new PushOutcome.Unavailable(true), type));
        Assert.IsType<RetryDecision.RetryAfterDelay>(Decide(new PushOutcome.NoAnswer(NoAnswerCause.TransportFailure), type));
        Assert.IsType<RetryDecision.RetryAfterDelay>(Decide(new PushOutcome.NoAnswer(NoAnswerCause.HttpStatus, 502), type));
    }

    [Fact]
    public void NothingIsRetriedOnceTheAttemptsAreUsedUp()
    {
        Assert.IsType<RetryDecision.GiveUp>(Decide(new PushOutcome.Unavailable(false), PushType.Background, 4));
        Assert.IsType<RetryDecision.GiveUp>(Decide(new PushOutcome.RateLimited(1), PushType.Background, 4));
        Assert.IsType<RetryDecision.GiveUp>(Decide(new PushOutcome.ClockSkew(1), PushType.Background, 4));
    }

    [Fact]
    public void AtLeastOneAttemptIsRequired()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new RetryOptions { MaxAttempts = 0 });
    }
}

public class RetryingSenderTests
{
    private const string Accepted = "{\"result\":\"accepted\"}";

    private static (RetryingSender Sender, FakeTransport Transport, FakeDelay Delay, CountingRandom NonceSource, FakeClock Clock, RelayClient Client) Setup()
    {
        var transport = new FakeTransport();
        var nonceSource = new CountingRandom();
        var clock = new FakeClock(1000);
        var client = new RelayClient(TestData.IdentityA(), TestData.AppId, transport, clock, nonceSource);
        var delay = new FakeDelay();
        var sender = new RetryingSender(client, clock, delay, new CountingRandom(), new RetryOptions { MaxAttempts = 4 });
        return (sender, transport, delay, nonceSource, clock, client);
    }

    [Fact]
    public async Task ClockSkewIsRetriedOnceSignedWithTheRelayTimeAndTheIdAndCiphertextAreKept()
    {
        (RetryingSender sender, FakeTransport transport, FakeDelay delay, CountingRandom nonceSource, _, RelayClient client) = Setup();
        transport.Answer(200, "{\"result\":\"clock_skew\",\"relay_time\":5000}").Answer(200, Accepted);
        using ContentKey key = TestData.Key();
        PushRequest request = client.CreateAlert(TestData.Ticket, key, new AlertContent("t", "b"), TestData.Normal);
        int drawsAfterCreate = nonceSource.Calls;

        SendReport report = await sender.SendAsync(request);

        Assert.IsType<PushOutcome.Accepted>(report.Outcome);
        Assert.Equal(2, report.Attempts);
        Assert.Equal(1000, transport.Sent[0].Timestamp);
        Assert.Equal(5000, transport.Sent[1].Timestamp);
        Assert.Empty(delay.Delays);
        Assert.Equal(drawsAfterCreate, nonceSource.Calls);
        Assert.Equal(transport.Sent[0].Id, transport.Sent[1].Id);
    }

    [Fact]
    public async Task ASecondClockSkewIsAServerFaultAndStops()
    {
        (RetryingSender sender, FakeTransport transport, _, _, _, RelayClient client) = Setup();
        transport.Answer(200, "{\"result\":\"clock_skew\",\"relay_time\":5000}").Answer(200, "{\"result\":\"clock_skew\",\"relay_time\":5000}");

        SendReport report = await sender.SendAsync(client.CreateBackground(TestData.Ticket, TestData.Normal));

        Assert.Equal(2, report.Attempts);
        Assert.IsType<PushOutcome.ClockSkew>(report.Outcome);
        Assert.Equal(new ServerAction.FixClockAndRetryOnce(5000), report.Action);
    }

    [Fact]
    public async Task RateLimitedWaitsRetryAfterThenSends()
    {
        (RetryingSender sender, FakeTransport transport, FakeDelay delay, _, _, RelayClient client) = Setup();
        transport.Answer(200, "{\"result\":\"rate_limited\",\"retry_after\":9}").Answer(200, Accepted);
        using ContentKey key = TestData.Key();

        SendReport report = await sender.SendAsync(client.CreateAlert(TestData.Ticket, key, new AlertContent("t", "b"), TestData.Normal));

        Assert.Equal(2, report.Attempts);
        Assert.Equal([TimeSpan.FromSeconds(9)], delay.Delays);
    }

    [Fact]
    public async Task AnAlertWithAnUncertainHandOffIsSentExactlyOnce()
    {
        foreach (Action<FakeTransport> script in new Action<FakeTransport>[]
        {
            t => t.Answer(200, "{\"result\":\"unavailable\",\"handed_off\":true}"),
            t => t.Fail(),
            t => t.Answer(503, string.Empty),
            t => t.Answer(200, "garbage"),
            t => t.Answer(429, string.Empty),
        })
        {
            (RetryingSender sender, FakeTransport transport, FakeDelay delay, _, _, RelayClient client) = Setup();
            script(transport);
            using ContentKey key = TestData.Key();

            SendReport report = await sender.SendAsync(client.CreateAlert(TestData.Ticket, key, new AlertContent("t", "b"), TestData.Normal));

            Assert.Equal(1, report.Attempts);
            Assert.Single(transport.Sent);
            Assert.Empty(delay.Delays);
            Assert.IsType<ServerAction.DoNotRetryMayBeDelivered>(report.Action);
        }
    }

    [Fact]
    public async Task AnAlertThatProvablyDidNotReachTheProviderIsRetriedWithBackoff()
    {
        (RetryingSender sender, FakeTransport transport, FakeDelay delay, _, _, RelayClient client) = Setup();
        transport.Answer(200, "{\"result\":\"unavailable\",\"handed_off\":false}").Answer(200, "{\"result\":\"unavailable\",\"handed_off\":false}").Answer(200, Accepted);
        using ContentKey key = TestData.Key();

        SendReport report = await sender.SendAsync(client.CreateAlert(TestData.Ticket, key, new AlertContent("t", "b"), TestData.Normal));

        Assert.Equal(3, report.Attempts);
        Assert.Equal(2, delay.Delays.Count);
        Assert.True(delay.Delays[1] > delay.Delays[0]);
    }

    [Fact]
    public async Task ABackgroundPushIsRetriedUpToTheAttemptLimitOnNoAnswer()
    {
        (RetryingSender sender, FakeTransport transport, FakeDelay delay, _, _, RelayClient client) = Setup();
        transport.Fail().Fail().Fail().Fail().Fail();

        SendReport report = await sender.SendAsync(client.CreateBackground(TestData.Ticket, TestData.Normal));

        Assert.Equal(4, report.Attempts);
        Assert.Equal(3, delay.Delays.Count);
        Assert.IsType<PushOutcome.NoAnswer>(report.Outcome);
        Assert.IsType<ServerAction.RetryWithBackoff>(report.Action);
    }

    [Fact]
    public async Task TheDefaultSendNeverRetries()
    {
        var transport = new FakeTransport().Answer(200, "{\"result\":\"unavailable\",\"handed_off\":false}");
        RelayClient client = TestData.Client(transport);

        PushOutcome outcome = await client.SendAsync(client.CreateBackground(TestData.Ticket, TestData.Normal));

        Assert.Equal(new PushOutcome.Unavailable(false), outcome);
        Assert.Single(transport.Sent);
    }

    [Fact]
    public async Task CancellationIsNotSwallowed()
    {
        (RetryingSender sender, _, _, _, _, RelayClient client) = Setup();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        var transport = new CancellingTransport();
        var cancelling = new RelayClient(TestData.IdentityA(), TestData.AppId, transport, new FakeClock(1), new CountingRandom());
        await Assert.ThrowsAsync<OperationCanceledException>(() => cancelling.SendAsync(cancelling.CreateBackground(TestData.Ticket, TestData.Normal), cts.Token));
        Assert.NotNull(sender);
        Assert.NotNull(client);
    }

    private sealed class CancellingTransport : IRelayTransport
    {
        public string Host => "push.example.test";

        public Task<TransportResponse> SendAsync(SignedEnvelope envelope, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(new TransportResponse(200, Encoding.UTF8.GetBytes("{\"result\":\"accepted\"}")));
        }
    }
}
