using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

/// <summary>
/// The ID token's signature, checked by the verifier sidecar.
///
/// Ultidem signs its tokens with ML-DSA-87 (<c>alg: "ML-DSA-87"</c>, keys
/// published as <c>kty: "AKP"</c> JWKs) and nothing classical beside
/// it, which Microsoft.IdentityModel does not verify. Program.cs sets
/// <see cref="Validator"/> as the handler's <c>SignatureValidator</c>: the
/// sidecar's <c>POST /token</c> checks the signature against the provider
/// JWKS with @ultidem/sdk (and the issuer, this client as audience, expiry),
/// and the handler then checks issuer, audience, lifetime and nonce as it does
/// for any provider. Anything the sidecar does not confirm, an unreachable
/// sidecar included, is an invalid signature: there is no ES256 or RS256
/// fallback.
/// </summary>
public static class SidecarIdToken
{
    // Synchronous on purpose: SignatureValidator is a synchronous delegate,
    // and HttpClient.Send is the synchronous API (no sync-over-async).
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(10) };

    public static SignatureValidator Validator(string verifierUrl, string clientId) =>
        (token, _) =>
        {
            var reason = Verify(verifierUrl, clientId, token, Http.Send);
            if (reason is not null)
                throw new SecurityTokenInvalidSignatureException($"id_token refused: {reason}");
            return new JsonWebToken(token);
        };

    /// <summary>Null when the sidecar confirmed the token; otherwise its reason code.</summary>
    public static string? Verify(string verifierUrl, string clientId, string token,
        Func<HttpRequestMessage, HttpResponseMessage> send)
    {
        try
        {
            var body = JsonSerializer.Serialize(new Dictionary<string, string>
            {
                ["token"] = token,
                ["audience"] = clientId,
                ["typ"] = "JWT",
            });
            using var request = new HttpRequestMessage(HttpMethod.Post, $"{verifierUrl}/token")
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json"),
            };
            using var response = send(request);
            if (!response.IsSuccessStatusCode)
                return "VERIFIER_UNAVAILABLE";
            using var verdict = JsonDocument.Parse(response.Content.ReadAsStream());
            var root = verdict.RootElement;
            if (root.TryGetProperty("ok", out var ok) && ok.ValueKind == JsonValueKind.True
                && root.TryGetProperty("claims", out var claims) && claims.ValueKind == JsonValueKind.Object)
                return null;
            return root.TryGetProperty("reason", out var reason) && reason.ValueKind == JsonValueKind.String
                ? reason.GetString()
                : "TOKEN_SIGNATURE_INVALID";
        }
        catch
        {
            return "VERIFIER_UNAVAILABLE";
        }
    }
}
