namespace PushRelay.Client.Core;

internal static class RandomExtensions
{
    /// <summary>
    /// Returns exactly <paramref name="length"/> random bytes from one call of the source. A short read is
    /// an error: the buffer is wiped and nothing partly random is ever used.
    /// </summary>
    public static byte[] NextBytes(this IRandomSource source, int length)
    {
        var buffer = new byte[length];
        int written = source.GetBytes(buffer);
        if (written != length)
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(buffer);
            throw new InvalidOperationException("The random source returned fewer bytes than requested.");
        }

        return buffer;
    }
}
