using Org.BouncyCastle.Math.EC.Rfc8032;

namespace PushRelay.Client.Core;

/// <summary>
/// The one place that touches the Ed25519 library (BouncyCastle, managed code). RFC 8032 pure Ed25519:
/// signing is deterministic, and verification rejects a scalar S that is not smaller than the group order.
/// </summary>
internal static class Ed25519Primitive
{
    public static byte[] PublicKeyFromSeed(ReadOnlySpan<byte> seed)
    {
        byte[] seedCopy = seed.ToArray();
        try
        {
            var publicKey = new byte[Limits.Ed25519PublicKeyBytes];
            Ed25519.GeneratePublicKey(seedCopy, 0, publicKey, 0);
            return publicKey;
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(seedCopy);
        }
    }

    public static byte[] Sign(ReadOnlySpan<byte> seed, ReadOnlySpan<byte> message)
    {
        byte[] seedCopy = seed.ToArray();
        byte[] messageCopy = message.ToArray();
        try
        {
            var signature = new byte[Limits.Ed25519SignatureBytes];
            Ed25519.Sign(seedCopy, 0, messageCopy, 0, messageCopy.Length, signature, 0);
            return signature;
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(seedCopy);
        }
    }

    public static bool Verify(ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message)
    {
        if (signature.Length != Limits.Ed25519SignatureBytes || publicKey.Length != Limits.Ed25519PublicKeyBytes)
        {
            return false;
        }

        byte[] sig = signature.ToArray();
        byte[] pk = publicKey.ToArray();
        byte[] msg = message.ToArray();
        return Ed25519.Verify(sig, 0, pk, 0, msg, 0, msg.Length);
    }
}
