namespace PushRelay.Client.Core;

/// <summary>Numeric limits of the contract (README sections 1, 6, 9), checked locally before sending.</summary>
internal static class Limits
{
    public const int MaxEnvelopeBytes = 8192;
    public const int MaxTicketChars = 2048;
    public const int MaxTtlSeconds = 604800;
    public const int MaxCollapseBytes = 32;
    public const int MaxContentBlocks = 10;
    public const int ContentBlock = 256;
    public const int MaxPaddedContentBytes = 2560;
    public const int NonceBytes = 12;
    public const int TagBytes = 16;
    public const int ContentKeyBytes = 32;
    public const int EnvelopeIdBytes = 16;
    public const int Ed25519SeedBytes = 32;
    public const int Ed25519PublicKeyBytes = 32;
    public const int Ed25519SignatureBytes = 64;
    public const long MaxSafeInteger = 9007199254740992; // 2^53
    public const long StaleWindowPast = 86400;
    public const long StaleWindowFuture = 2592000;
    /// <summary>The deepest level at which a value may stand in a document; the top-level object is level 0 (section 1, rule 6).</summary>
    public const int MaxJsonLevel = 16;

    /// <summary>
    /// The deepest level inside a <c>state</c> or <c>attributes</c> object, counted from that object (level 0).
    /// The object sits at level 2 of the envelope (<c>body</c> is level 1), so it may go 14 levels further (section 6.3).
    /// </summary>
    public const int MaxEmbeddedJsonDepth = MaxJsonLevel - 2;

    /// <summary>The default port of https: it is never part of the signed host (section 6.1).</summary>
    public const int DefaultHttpsPort = 443;

    /// <summary>A <c>relay_time</c> further than this from the local clock is ignored (section 7, "Using relay_time").</summary>
    public const long MaxRelayTimeDeviationSeconds = 86400;
    public const int MaxAlertArgs = 8;
    public const int MaxResponseBytes = 4096;
}
