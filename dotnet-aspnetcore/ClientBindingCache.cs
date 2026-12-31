using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

/// <summary>
/// A presentation request could not be minted. <see cref="Code"/> is the JSON
/// error to answer with a 503: <c>client_binding_unavailable</c> or
/// <c>fact_definitions_unavailable</c>.
/// </summary>
public sealed class SignInUnavailableException(string code, string detail, string? reason = null)
    : Exception($"{code}: {detail}")
{
    public string Code { get; } = code;
    public string? Reason { get; } = reason;
}

/// <summary>
/// This app's client binding — the request's <c>client</c> member.
///
/// Subjects are keyed on the OAuth CLIENT, not the origin, so a request names
/// the client, and the extension refuses a client whose binding (a JWS the
/// IdP signs listing the client's origins) does not list the page's origin.
/// Fetched from <c>{issuer}/api/oauth/client-binding</c> with the client
/// credentials (HTTP Basic, like the token endpoint) and cached until an hour
/// before it expires; a refresh that fails keeps serving the cached binding
/// while it is still valid. The signature is checked by the extension and the
/// verifier; here it is only decoded, to read <c>exp</c> and to catch a
/// misconfigured issuer at the first sign-in.
/// </summary>
public sealed class ClientBindingCache(IHttpClientFactory httpFactory, string issuer, string clientId,
    string clientSecret)
{
    private readonly string _issuer = issuer.TrimEnd('/');
    private readonly SemaphoreSlim _lock = new(1, 1);
    private (Dictionary<string, object?> Client, long ExpiresAt)? _cached;

    /// <summary><c>{ issuer, id, binding }</c>; throws <see cref="SignInUnavailableException"/>.</summary>
    public async Task<Dictionary<string, object?>> ClientAsync()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        await _lock.WaitAsync();
        try
        {
            if (_cached is { } fresh && fresh.ExpiresAt - 3600 > now)
                return fresh.Client;
            try
            {
                _cached = await LoadAsync();
            }
            catch (SignInUnavailableException) when (_cached is { } stale && stale.ExpiresAt - 60 > now)
            {
                return stale.Client;
            }
            return _cached.Value.Client;
        }
        finally
        {
            _lock.Release();
        }
    }

    private async Task<(Dictionary<string, object?>, long)> LoadAsync()
    {
        string? binding = null;
        string failure = "client binding fetch failed";
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"{_issuer}/api/oauth/client-binding");
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic",
                Convert.ToBase64String(Encoding.UTF8.GetBytes($"{clientId}:{clientSecret}")));
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            var client = httpFactory.CreateClient();
            client.Timeout = TimeSpan.FromSeconds(10);
            using var response = await client.SendAsync(request);
            if (!response.IsSuccessStatusCode)
                failure = $"client binding fetch failed (HTTP {(int)response.StatusCode})";
            else
            {
                using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
                if (doc.RootElement.TryGetProperty("binding", out var b) && b.ValueKind == JsonValueKind.String)
                    binding = b.GetString();
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            failure = $"client binding fetch failed ({ex.Message})";
        }

        var parts = binding?.Split('.') ?? [];
        using var payload = parts.Length == 3 ? DecodeSegment(parts[1]) : null;
        var root = payload?.RootElement;
        if (root is not { ValueKind: JsonValueKind.Object } p
            || !p.TryGetProperty("sub", out var sub) || sub.ValueKind != JsonValueKind.String
            || sub.GetString() != clientId
            || !p.TryGetProperty("exp", out var exp) || !exp.TryGetInt64(out var expiresAt))
            throw new SignInUnavailableException("client_binding_unavailable", failure);
        var iss = p.TryGetProperty("iss", out var issEl) ? issEl.GetString() : null;
        if (iss != _issuer)
            throw new SignInUnavailableException("client_binding_unavailable",
                $"client binding names issuer {iss}, expected {_issuer} — check ULTIDEM_ISSUER_URI");
        return (new Dictionary<string, object?>
        {
            ["issuer"] = _issuer,
            ["id"] = clientId,
            ["binding"] = binding,
        }, expiresAt);
    }

    private static JsonDocument? DecodeSegment(string segment)
    {
        try
        {
            var b64 = segment.Replace('-', '+').Replace('_', '/');
            b64 += new string('=', (4 - b64.Length % 4) % 4);
            return JsonDocument.Parse(Convert.FromBase64String(b64));
        }
        catch (Exception ex) when (ex is FormatException or JsonException)
        {
            return null;
        }
    }
}
