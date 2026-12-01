using System.Net;
using System.Net.Http.Headers;
using PushRelay.Client.Core;

namespace PushRelay.Client.Adapters;

/// <summary>Options of <see cref="HttpRelayTransport"/>.</summary>
public sealed class HttpRelayTransportOptions
{
    /// <summary>Upper bound for one request including reading the answer; default 10 seconds.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>The most response bytes that are read; default 4096 (a typed result is under 100 bytes).</summary>
    public int MaxResponseBytes { get; init; } = Limits.MaxResponseBytes;
}

/// <summary>
/// <see cref="IRelayTransport"/> over <see cref="HttpClient"/>. The caller owns the client and its handler
/// (proxy, certificates, connection pooling). TLS is left entirely to the platform: this class sets no
/// certificate validation callback and accepts only <c>https</c> addresses.
/// </summary>
/// <remarks>
/// Redirects must not be followed: create the handler with <see cref="CreateHandler"/>. If another handler
/// follows a redirect anyway, the answer is discarded as <see cref="NoAnswerCause.Redirected"/> (the body
/// was already sent; the signature binds it to the host it was meant for). Thread-safe like
/// <see cref="HttpClient"/>.
/// </remarks>
public sealed class HttpRelayTransport : IRelayTransport
{
    private readonly HttpClient _client;
    private readonly Uri _endpoint;
    private readonly HttpRelayTransportOptions _options;

    /// <summary>Creates the transport.</summary>
    /// <param name="client">The caller's client. Its own <c>Timeout</c> is not changed.</param>
    /// <param name="relayAddress">The address of the relay instance, <c>https</c> only, for example <c>https://push.example.test</c>.</param>
    /// <param name="options">Optional limits.</param>
    public HttpRelayTransport(HttpClient client, Uri relayAddress, HttpRelayTransportOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(relayAddress);
        if (!relayAddress.IsAbsoluteUri || relayAddress.Scheme != Uri.UriSchemeHttps)
        {
            throw new ArgumentException("The relay address must be an absolute https address.", nameof(relayAddress));
        }

        // Uri writes the host in lower case and leaves the port out when it is the scheme's default, so
        // https://Push.Example.org:443/ gives push.example.org: the form the relay verifies (README 6.1).
        string host = relayAddress.Authority;
        if (!Syntax.IsHost(host) || !string.IsNullOrEmpty(relayAddress.UserInfo))
        {
            throw new ArgumentException("The relay address has an invalid host.", nameof(relayAddress));
        }

        if (!Syntax.IsCanonicalHost(host))
        {
            throw new ArgumentException("The relay address does not give a host in the form the relay verifies: lower case, no port 443.", nameof(relayAddress));
        }

        _options = options ?? new HttpRelayTransportOptions();
        if (_options.Timeout <= TimeSpan.Zero || _options.MaxResponseBytes < 1)
        {
            throw new ArgumentException("Timeout and response limit must be positive.", nameof(options));
        }

        _client = client;
        _endpoint = new Uri(relayAddress, "/v1/push");
        Host = host;
    }

    /// <inheritdoc />
    public string Host { get; }

    /// <summary>A handler for the client: redirects are not followed, no cookies, no credentials.</summary>
    public static SocketsHttpHandler CreateHandler()
    {
        return new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = true,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        };
    }

    /// <inheritdoc />
    public async Task<TransportResponse> SendAsync(SignedEnvelope envelope, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_options.Timeout);

        using var request = new HttpRequestMessage(HttpMethod.Post, _endpoint);
        var content = new ReadOnlyMemoryContent(envelope.Body);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        request.Content = content;
        request.Headers.TryAddWithoutValidation("Relay-Signature", envelope.Signature);

        try
        {
            using HttpResponseMessage response = await _client
                .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token)
                .ConfigureAwait(false);

            if (response.RequestMessage?.RequestUri is { } final && final != _endpoint)
            {
                return new TransportResponse(302, ReadOnlyMemory<byte>.Empty);
            }

            (byte[] body, bool truncated) = await ReadBoundedAsync(response.Content, timeout.Token).ConfigureAwait(false);
            return new TransportResponse((int)response.StatusCode, body, truncated);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new RelayTransportException("The request timed out.");
        }
        catch (HttpRequestException ex)
        {
            throw new RelayTransportException("The request failed.", ex);
        }
        catch (IOException ex)
        {
            throw new RelayTransportException("Reading the answer failed.", ex);
        }
    }

    private async Task<(byte[] Body, bool Truncated)> ReadBoundedAsync(HttpContent content, CancellationToken token)
    {
        using Stream stream = await content.ReadAsStreamAsync(token).ConfigureAwait(false);
        var buffer = new byte[_options.MaxResponseBytes + 1];
        int total = 0;
        while (total < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(total), token).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            total += read;
        }

        bool truncated = total > _options.MaxResponseBytes;
        return (buffer.AsSpan(0, Math.Min(total, _options.MaxResponseBytes)).ToArray(), truncated);
    }
}
