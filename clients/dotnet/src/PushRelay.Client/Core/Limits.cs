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
    public const int MaxEmbeddedJsonDepth = 12;
    public const int MaxAlertArgs = 8;
    public const int MaxResponseBytes = 4096;
}
