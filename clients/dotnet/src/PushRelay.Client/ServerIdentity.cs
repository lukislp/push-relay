using System.Diagnostics;
using System.Security.Cryptography;
using PushRelay.Client.Core;

namespace PushRelay.Client;

/// <summary>
/// The server's Ed25519 identity (README section 2). The private key is the 32-byte RFC 8032 seed. The
/// <c>server_id</c> is <c>b64(SHA-256(public key))</c>.
/// </summary>
/// <remarks>
/// <para>
/// The library never stores or logs the key: the server persists it (see <see cref="ExportPrivateKey"/>).
/// <see cref="Dispose"/> wipes the library's copy of the seed. What cannot be guaranteed: copies the
/// runtime or the caller made earlier (the array returned by <see cref="ExportPrivateKey"/>, the input of
/// <see cref="FromPrivateKey"/>), pages swapped to disk, and the temporary state inside the Ed25519
/// implementation while it signs.
/// </para>
/// <para>Thread safety: an instance may be used from many threads; <see cref="Dispose"/> must not race with use.</para>
/// </remarks>
[DebuggerDisplay("ServerIdentity {ServerId,nq}")]
public sealed class ServerIdentity : IDisposable
{
    [DebuggerBrowsable(DebuggerBrowsableState.Never)]
    private readonly byte[] _seed;
    private readonly byte[] _publicKey;
    private bool _disposed;

    private ServerIdentity(byte[] seed)
    {
        _seed = seed;
        _publicKey = Ed25519Primitive.PublicKeyFromSeed(seed);
        PublicKeyBase64Url = Base64Url.Encode(_publicKey);
        ServerId = Base64Url.Encode(SHA256.HashData(_publicKey));
    }

    /// <summary>The 32-byte public key as <c>b64</c> (the envelope member <c>pub</c>).</summary>
    public string PublicKeyBase64Url { get; }

    /// <summary><c>b64(SHA-256(public key))</c>: the identity the app registers its tickets for.</summary>
    public string ServerId { get; }

    /// <summary>The raw 32-byte public key.</summary>
    public ReadOnlyMemory<byte> PublicKey => _publicKey;

    /// <summary>Creates a new identity from 32 random bytes of <paramref name="random"/>.</summary>
    public static ServerIdentity Generate(IRandomSource random)
    {
        ArgumentNullException.ThrowIfNull(random);
        byte[] seed = random.NextBytes(Limits.Ed25519SeedBytes);
        return new ServerIdentity(seed);
    }

    /// <summary>
    /// Imports a private key: exactly the 32-byte RFC 8032 seed that <see cref="ExportPrivateKey"/> returns.
    /// The input is copied; the caller may wipe its own buffer.
    /// </summary>
    public static ServerIdentity FromPrivateKey(ReadOnlySpan<byte> seed)
    {
        if (seed.Length != Limits.Ed25519SeedBytes)
        {
            throw new ArgumentException("A private key is exactly 32 bytes (the RFC 8032 seed).", nameof(seed));
        }

        return new ServerIdentity(seed.ToArray());
    }

    /// <summary>
    /// Returns a copy of the private key in the one supported encoding: the 32-byte seed of RFC 8032
    /// section 5.1.5, raw. It is the form the contract's vectors carry (as hex), has no parsing surface and
    /// no wrapper to get wrong. The caller stores it (a secret store, never a log or a plain file) and
    /// should wipe the array after use. The library writes it nowhere.
    /// </summary>
    public byte[] ExportPrivateKey()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return (byte[])_seed.Clone();
    }

    /// <summary>Wipes the library's copy of the private key. Later signing throws <see cref="ObjectDisposedException"/>.</summary>
    public void Dispose()
    {
        _disposed = true;
        CryptographicOperations.ZeroMemory(_seed);
    }

    /// <summary>Redacted by construction: only the public <c>server_id</c> is shown.</summary>
    public override string ToString() => $"ServerIdentity {{ ServerId = {ServerId} }}";

    internal byte[] Sign(ReadOnlySpan<byte> message)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return Ed25519Primitive.Sign(_seed, message);
    }
}
