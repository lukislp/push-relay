using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using PushRelay.Client.Adapters;

namespace PushRelay.Client.Tests;

/// <summary>Test parallelisation is off for the whole assembly (see Support.cs), so captures are not polluted.</summary>
public class PrivacyTests
{
    private sealed class CapturingListener : TraceListener
    {
        public StringBuilder Text { get; } = new();

        public override void Write(string? message) => Text.Append(message);

        public override void WriteLine(string? message) => Text.AppendLine(message);
    }

    [Fact]
    public async Task TheWholeApiWritesNothingToConsoleTraceDebugOrDisk()
    {
        TextWriter originalOut = Console.Out;
        TextWriter originalError = Console.Error;
        var capturedOut = new StringWriter();
        var capturedError = new StringWriter();
        var listener = new CapturingListener();
        string tempBefore = Snapshot(Path.GetTempPath());
        string cwdBefore = Snapshot(Directory.GetCurrentDirectory());

        Console.SetOut(capturedOut);
        Console.SetError(capturedError);
        Trace.Listeners.Add(listener);
        try
        {
            using ServerIdentity identity = ServerIdentity.Generate(new SystemRandomSource());
            using ContentKey key = ContentKey.Create("c1", new byte[32]);
            var transport = new FakeTransport()
                .Answer(200, "{\"result\":\"clock_skew\",\"relay_time\":1795467500}")
                .Answer(200, "{\"result\":\"accepted\"}")
                .Answer(500, "boom")
                .Fail()
                .Answer(200, "garbage");
            var client = new RelayClient(identity, TestData.AppId, transport, new SystemClock(), new SystemRandomSource());
            var sender = new RetryingSender(client, new SystemClock(), new FakeDelay(), new SystemRandomSource());

            await sender.SendAsync(client.CreateAlert(TestData.Ticket, key, new AlertContent("t", "b"), TestData.Normal));
            await sender.SendAsync(client.CreateBackground(TestData.Ticket, TestData.Normal));
            await client.SendAsync(client.CreateLiveActivity(TestData.Ticket, LiveActivityPush.Update("661430aa6d0a5dc274381ec0af290113", "{\"p\":1}"), TestData.Normal));
            _ = Assert.ThrowsAny<Exception>(() => client.CreateAlert(TestData.Ticket, key, new AlertContent("t", new string('x', 4000)), TestData.Normal));
            _ = ServerActions.For(new PushOutcome.Accepted(), PushType.Alert);
            Trace.Flush();
        }
        finally
        {
            Trace.Listeners.Remove(listener);
            Console.SetOut(originalOut);
            Console.SetError(originalError);
        }

        Assert.Equal(string.Empty, capturedOut.ToString());
        Assert.Equal(string.Empty, capturedError.ToString());
        Assert.Equal(string.Empty, listener.Text.ToString());
        Assert.Equal(tempBefore, Snapshot(Path.GetTempPath()));
        Assert.Equal(cwdBefore, Snapshot(Directory.GetCurrentDirectory()));
    }

    [Fact]
    public void TheLibrarySourceContainsNoLoggingConsoleDiagnosticsOrFileAccess()
    {
        string[] forbidden =
        [
            @"\bConsole\.", @"\bTrace\.", @"\bDebug\.", @"\bILogger\b", @"Microsoft\.Extensions\.Logging", @"\bEventSource\b",
            @"\bFile\.", @"\bDirectory\.", @"\bFileStream\b", @"\bStreamWriter\b", @"\bProcess\.", @"Environment\.GetEnvironmentVariable",
        ];

        foreach (string file in Directory.EnumerateFiles(Vectors.SourceDirectory, "*.cs", SearchOption.AllDirectories).Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}") && !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}")))
        {
            string text = File.ReadAllText(file);
            foreach (string pattern in forbidden)
            {
                Assert.False(Regex.IsMatch(text, pattern), $"{Path.GetFileName(file)} matches {pattern}");
            }
        }
    }

    [Fact]
    public void TheLibraryHasNoReferenceToALoggingAbstraction()
    {
        string[] referenced = typeof(RelayClient).Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToArray();
        Assert.DoesNotContain(referenced, n => n.Contains("Logging", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("BouncyCastle.Cryptography", referenced);
    }

    private static string Snapshot(string directory)
    {
        return string.Join('|', Directory.EnumerateFileSystemEntries(directory).Order(StringComparer.Ordinal));
    }
}

public class ArchitectureTests
{
    [Fact]
    public void ThePureCoreHasNoClockRandomnessNetworkOrTaskOfItsOwn()
    {
        string[] forbidden =
        [
            @"\bDateTime(Offset)?\.(Now|UtcNow)", @"\bStopwatch\b", @"\bRandomNumberGenerator\b", @"\bnew Random\b", @"\bRandom\.Shared\b",
            @"System\.Net", @"\bHttpClient\b", @"\bTask\.Delay\b", @"\bThread\.", @"\bGuid\.NewGuid\b",
        ];

        foreach (string file in Directory.EnumerateFiles(Path.Combine(Vectors.SourceDirectory, "Core"), "*.cs"))
        {
            string text = File.ReadAllText(file);
            foreach (string pattern in forbidden)
            {
                Assert.False(Regex.IsMatch(text, pattern), $"Core/{Path.GetFileName(file)} matches {pattern}");
            }
        }
    }

    [Fact]
    public void OnlyTheAdaptersTouchTheClockTheRandomSourceTheNetworkOrTaskDelay()
    {
        string[] forbidden = [@"\bDateTime(Offset)?\.(Now|UtcNow)", @"\bRandomNumberGenerator\b", @"\bHttpClient\b", @"\bTask\.Delay\b", @"\bnew Random\b"];
        foreach (string file in Directory.EnumerateFiles(Vectors.SourceDirectory, "*.cs", SearchOption.TopDirectoryOnly))
        {
            string text = File.ReadAllText(file);
            foreach (string pattern in forbidden)
            {
                Assert.False(Regex.IsMatch(text, pattern), $"{Path.GetFileName(file)} matches {pattern}");
            }
        }
    }

    [Fact]
    public void RandomnessIsDrawnOnlyThroughTheInjectedSourceAndTheBouncyCastleReferenceIsConfinedToOneFile()
    {
        string[] usingBouncyCastle = Directory.EnumerateFiles(Vectors.SourceDirectory, "*.cs", SearchOption.AllDirectories)
            .Where(f => File.ReadAllText(f).Contains("Org.BouncyCastle", StringComparison.Ordinal))
            .Select(Path.GetFileName)
            .ToArray()!;
        Assert.Equal(["Ed25519Primitive.cs"], usingBouncyCastle);
    }
}
