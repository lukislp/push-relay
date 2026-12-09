using System.Text;
using PushRelay.Client.Core;

namespace PushRelay.Client.Tests;

/// <summary>The optional <c>dest</c> member of the alert content (README section 9).</summary>
public class AlertDestinationTests
{
    private const string Id = "NSjm9jdBGmHpPHmC2NbhCg";

    private static string Encrypt(ContentKey key, string plaintext)
    {
        return AlertContentCipher.EncryptWithNonce(key, TestData.AppId, PushType.Alert, Encoding.UTF8.GetBytes(plaintext), new byte[12]);
    }

    private static DecryptedAlert? Read(ContentKey key, string plaintext)
    {
        return AlertContentCipher.TryDecrypt(key, TestData.AppId, PushType.Alert, Encrypt(key, plaintext));
    }

    [Fact]
    public void RoundTripWithADestinationReturnsItAndWithoutOneReturnsNull()
    {
        using ContentKey key = TestData.Key();

        string withDest = AlertContentCipher.Encrypt(key, TestData.AppId, Id, new AlertContent("Done", "Lawn", "mower-map"), new CountingRandom());
        DecryptedAlert? read = AlertContentCipher.TryDecrypt(key, TestData.AppId, PushType.Alert, withDest);
        Assert.NotNull(read);
        Assert.Equal("mower-map", read.Destination);
        Assert.Equal("Done", read.Title);
        Assert.Equal("Lawn", read.Body);
        Assert.Equal(Id, read.Id);

        string without = AlertContentCipher.Encrypt(key, TestData.AppId, Id, new AlertContent("Done", "Lawn"), new CountingRandom());
        DecryptedAlert? readWithout = AlertContentCipher.TryDecrypt(key, TestData.AppId, PushType.Alert, without);
        Assert.NotNull(readWithout);
        Assert.Null(readWithout.Destination);

        // A null destination is the same as none.
        Assert.Null(new AlertContent("Done", "Lawn", null).Destination);
    }

    [Fact]
    public void TheWriterEmitsTheMembersInAscendingOrderAndOmitsDestWhenThereIsNone()
    {
        Assert.Equal(
            "{\"body\":\"b\",\"dest\":\"a1-z\",\"id\":\"" + Id + "\",\"title\":\"t\"}",
            Encoding.UTF8.GetString(AlertContentCipher.BuildPlaintext(new AlertContent("t", "b", "a1-z"), Id)));
        Assert.Equal(
            "{\"body\":\"b\",\"id\":\"" + Id + "\",\"title\":\"t\"}",
            Encoding.UTF8.GetString(AlertContentCipher.BuildPlaintext(new AlertContent("t", "b"), Id)));
    }

    public static TheoryData<string> InvalidDestinations() =>
    [
        string.Empty, "Map", "1map", "-map", "map_zones", "map/zones", "https://example.com", "map zones", "mäher", "map\n", new string('a', 33),
    ];

    [Theory]
    [MemberData(nameof(InvalidDestinations))]
    public void AnInvalidDestinationIsRejectedOnWrite(string destination)
    {
        ArgumentException ex = Assert.Throws<ArgumentException>(() => new AlertContent("t", "b", destination));
        Assert.Equal("destination", ex.ParamName);
    }

    [Theory]
    [InlineData("a")]
    [InlineData("map")]
    [InlineData("mower-map-2")]
    [InlineData("abcdefghijklmnopqrstuvwxyz012345")]
    public void AValidDestinationIsAccepted(string destination)
    {
        Assert.Equal(destination, new AlertContent("t", "b", destination).Destination);
    }

    [Theory]
    [InlineData("\"Map\"")]
    [InlineData("\"1map\"")]
    [InlineData("\"https://example.com\"")]
    [InlineData("\"\"")]
    [InlineData("\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"")]
    [InlineData("7")]
    [InlineData("true")]
    [InlineData("[\"map\"]")]
    [InlineData("{\"x\":1}")]
    public void AnInvalidOrNonStringDestinationIsIgnoredOnReadAndTheRestIsKept(string destJson)
    {
        using ContentKey key = TestData.Key();
        DecryptedAlert? read = Read(key, "{\"body\":\"b\",\"dest\":" + destJson + ",\"id\":\"" + Id + "\",\"title\":\"t\"}");

        Assert.NotNull(read);
        Assert.Null(read.Destination);
        Assert.Equal("t", read.Title);
        Assert.Equal("b", read.Body);
        Assert.Equal(Id, read.Id);
    }

    [Fact]
    public void ADestinationDoesNotMakeAnAlertWithoutTextReadable()
    {
        using ContentKey key = TestData.Key();
        Assert.Null(Read(key, "{\"dest\":\"map\",\"id\":\"" + Id + "\"}"));
    }

    [Fact]
    public void ANullDestStillBreaksTheJsonRulesOfSectionOne()
    {
        using ContentKey key = TestData.Key();
        Assert.Null(Read(key, "{\"body\":\"b\",\"dest\":null,\"id\":\"" + Id + "\"}"));
    }

    [Fact]
    public void ThePaddedLimitCountsTheDestinationWithMaximalText()
    {
        using ContentKey key = TestData.Key();
        string dest = "a" + new string('b', 31);
        Assert.Equal(32, dest.Length);

        // Overhead of the compact plaintext with an empty body, then the longest body that still fits.
        int overhead = AlertContentCipher.BuildPlaintext(new AlertContent("t", string.Empty, dest), Id).Length;
        string fits = new('x', Limits.MaxPaddedContentBytes - overhead);
        string tooLong = new('x', Limits.MaxPaddedContentBytes - overhead + 1);

        byte[] exact = AlertContentCipher.BuildPlaintext(new AlertContent("t", fits, dest), Id);
        Assert.Equal(Limits.MaxPaddedContentBytes, exact.Length);

        string e = AlertContentCipher.Encrypt(key, TestData.AppId, Id, new AlertContent("t", fits, dest), new CountingRandom());
        DecryptedAlert? read = AlertContentCipher.TryDecrypt(key, TestData.AppId, PushType.Alert, e);
        Assert.NotNull(read);
        Assert.Equal(dest, read.Destination);
        Assert.Equal(fits, read.Body);

        var random = new ScriptedRandom();
        Assert.Throws<ArgumentException>(() => AlertContentCipher.Encrypt(key, TestData.AppId, Id, new AlertContent("t", tooLong, dest), random));
        Assert.Equal(0, random.Calls);

        // The same text without a destination is 42 bytes shorter and still fits: dest costs bytes.
        Assert.Equal(
            Limits.MaxPaddedContentBytes - (",\"dest\":\"".Length + dest.Length + 1),
            AlertContentCipher.BuildPlaintext(new AlertContent("t", fits), Id).Length);
    }
}
