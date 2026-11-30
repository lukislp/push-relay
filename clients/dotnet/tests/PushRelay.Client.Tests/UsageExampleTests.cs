using PushRelay.Client.Adapters;

namespace PushRelay.Client.Tests;

/// <summary>The flow of clients/dotnet/README.md, compiled and run against a fake relay.</summary>
public class UsageExampleTests
{
    [Fact]
    public async Task TheReadmeFlowRunsEndToEnd()
    {
        // 1. Identity.
        using ServerIdentity identity = ServerIdentity.Generate(new SystemRandomSource());
        byte[] privateKey = identity.ExportPrivateKey();
        using ServerIdentity again = ServerIdentity.FromPrivateKey(privateKey);
        Assert.Equal(identity.ServerId, again.ServerId);

        // 2. Transport (a fake stands in for the HTTP one) and client.
        var transport = new FakeTransport()
            .Answer(200, "{\"result\":\"accepted\"}")
            .Answer(200, "{\"result\":\"token_invalid\"}")
            .Answer(200, "{\"result\":\"unavailable\",\"handed_off\":false}")
            .Answer(200, "{\"result\":\"accepted\"}");
        var client = new RelayClient(identity, "example-app", transport, new SystemClock(), new SystemRandomSource());

        // 3. Stored values of one device.
        Ticket ticket = Ticket.Parse("t1.k1.QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo");
        using ContentKey contentKey = ContentKey.Create("c1", new byte[32]);

        // 4. Alert.
        PushRequest alert = client.CreateAlert(ticket, contentKey, new AlertContent("Mowing finished", "The front lawn is done."), new Delivery(Urgency.Normal, ttlSeconds: 3600));
        PushOutcome outcome = await client.SendAsync(alert, CancellationToken.None);
        Assert.IsType<ServerAction.None>(ServerActions.For(outcome, alert.Type));

        PushOutcome second = await client.SendAsync(client.CreateAlert(ticket, contentKey, new AlertContent("a", "b"), new Delivery(Urgency.Normal, 60)));
        Assert.IsType<ServerAction.DeleteTicketAndContentKey>(ServerActions.For(second, PushType.Alert));

        // Optional retry helper: the first answer is "not handed off", so it retries once.
        var sender = new RetryingSender(client, new SystemClock(), new FakeDelay(), new SystemRandomSource());
        SendReport report = await sender.SendAsync(client.CreateBackground(ticket, new Delivery(Urgency.TimeSensitive, 60)));
        Assert.Equal(2, report.Attempts);
        Assert.IsType<ServerAction.None>(report.Action);
    }
}
