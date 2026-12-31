using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

/// <summary>
/// Pending presentation requests (<c>"v": 2</c>), keyed by their
/// single-use nonce.
///
/// A request names this site's canonical origin, this app's client binding
/// (<see cref="ClientBindingCache"/>), a fresh nonce, and the request entries
/// for the facts it asks for. Facts are named on the wire by the digest of their
/// definition document; the verifier sidecar's <c>POST /entries</c>
/// turns a fact's published name and value names into that form, from the
/// published definitions rehashed to their ids.
///
/// One entry per sign-in attempt, taken (removed) exactly once at
/// verification — that single removal is what makes a replay find nothing.
/// The stored copy is what the verifier hashes: every proof is bound to
/// the One digest (<c>SHA-512 ‖ SHA3-512</c>) of the canonical JSON of the
/// request, recomputed from THIS copy,
/// never from anything the page sends.
///
/// In-memory store for this demonstration. Production uses a shared store with rate limits.
/// </summary>
public sealed class PresentationRequestStore(ClientBindingCache bindings, IHttpClientFactory httpFactory,
    string verifierUrl)
{
    /// <summary>The presentation request wire version.</summary>
    public const int PresentationVersion = 2;
    private const long TtlSeconds = 300;
    private readonly List<Entry> _entries = new();

    private readonly record struct Entry(Dictionary<string, object?> Request, long ExpiresAt);

    /// <summary>A ≥128-bit, printable-ASCII, single-use nonce (43 chars base64url).</summary>
    public static string MintNonce() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>
    /// Build and remember a request for <paramref name="origin"/> asking for
    /// <paramref name="facts"/> (<c>{ fact, disclose, maxAgeDays? }</c> by
    /// published name; empty for identity only — <c>identity:core</c> is
    /// implied and never listed). Throws <see cref="SignInUnavailableException"/>
    /// when the client binding or the fact definitions cannot be had: answer
    /// 503, never a request the extension refuses.
    /// </summary>
    public async Task<Dictionary<string, object?>> MintAsync(string origin,
        IReadOnlyList<Dictionary<string, object?>> facts)
    {
        var request = await BuildAsync(origin, facts);
        lock (_entries)
        {
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            _entries.RemoveAll(entry => entry.ExpiresAt <= now);
            // The global store holds 128 requests and evicts the oldest.
            // In production, add a rate limit per client.
            if (_entries.Count >= 128) _entries.RemoveAt(0);
            _entries.Add(new Entry(request, now + TtlSeconds));
        }
        return request;
    }

    // Age requests live only in the signed-in session.
    public async Task<Dictionary<string, object?>> BuildAsync(string origin,
        IReadOnlyList<Dictionary<string, object?>> facts)
    {
        var client = await bindings.ClientAsync();
        JsonElement credentials = facts.Count > 0
            ? await RequestEntriesAsync(facts)
            : JsonSerializer.SerializeToElement(Array.Empty<object>());
        var nonce = MintNonce();
        return new Dictionary<string, object?>
        {
            ["v"] = PresentationVersion,
            ["origin"] = origin,
            ["client"] = client,
            ["nonce"] = nonce,
            ["credentials"] = credentials,
        };
    }

    /// <summary>
    /// The <c>credentials</c> of a request, from fact names: <c>POST /entries</c>
    /// to the sidecar, which resolves each against the published definitions.
    /// </summary>
    private async Task<JsonElement> RequestEntriesAsync(IReadOnlyList<Dictionary<string, object?>> facts)
    {
        string detail;
        string? reason = null;
        try
        {
            var client = httpFactory.CreateClient();
            client.Timeout = TimeSpan.FromSeconds(10);
            using var response = await client.PostAsync($"{verifierUrl}/entries",
                new StringContent(JsonSerializer.Serialize(new { entries = facts }), Encoding.UTF8,
                    "application/json"));
            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            var root = doc.RootElement;
            if (response.IsSuccessStatusCode
                && root.TryGetProperty("ok", out var ok) && ok.ValueKind == JsonValueKind.True
                && root.TryGetProperty("credentials", out var creds) && creds.ValueKind == JsonValueKind.Array)
                return creds.Clone();
            reason = root.TryGetProperty("reason", out var r) ? r.ToString() : null;
            detail = reason != null ? $"{reason} " : $"HTTP {(int)response.StatusCode} ";
            if (root.TryGetProperty("fact", out var f))
                detail += f.ToString();
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            detail = $"verifier sidecar unreachable ({ex.Message})";
        }
        throw new SignInUnavailableException("fact_definitions_unavailable", detail.Trim(), reason);
    }

    /// <summary>
    /// Return the stored request for <paramref name="nonce"/> and forget it;
    /// <c>null</c> if unknown, already used, or expired.
    /// </summary>
    public Dictionary<string, object?>? Take(string? nonce)
    {
        if (string.IsNullOrEmpty(nonce))
            return null;
        lock (_entries)
        {
            var index = _entries.FindIndex(entry => (string?)entry.Request["nonce"] == nonce);
            if (index < 0) return null;
            var entry = _entries[index];
            _entries.RemoveAt(index);
            return entry.ExpiresAt > DateTimeOffset.UtcNow.ToUnixTimeSeconds() ? entry.Request : null;
        }
    }
}
