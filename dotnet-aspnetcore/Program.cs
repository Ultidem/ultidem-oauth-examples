// Sign in with One — ASP.NET Core minimal API + the built-in
// OpenIdConnect handler. The handler reads the discovery document from
// Authority, runs the authorization-code flow with PKCE (on by default for
// response_type=code), and validates the ID token's issuer, audience,
// lifetime and nonce. Ultidem signs it with ML-DSA-87, which the
// handler does not verify, so its signature goes to the verifier sidecar
// (SidecarIdToken.cs).
//
// This example also demonstrates a SECOND sign-in path: direct browser-
// extension sign-in, with local verification and no redirect. This server mints a presentation request (a single-use nonce, this
// app's client binding, and the facts it wants to see), the extension answers
// with an anonymous-credential PRESENTATION — zero-knowledge proofs bound to
// this origin and that exact request — and the ../verifier-sidecar process
// checks the proofs with @ultidem/sdk. What comes back is the user's
// pseudonym for this app's OAuth client as `sub` (`nym_…`), identical to the
// OAuth one. See /signin/request, /signin/verify and
// wwwroot/extension-signin.js.
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using static System.Net.WebUtility;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;

var issuer = Environment.GetEnvironmentVariable("ULTIDEM_ISSUER_URI")
             ?? "https://oauth.ultidem.com";
var clientId = Environment.GetEnvironmentVariable("ULTIDEM_CLIENT_ID") ?? "";
var clientSecret = Environment.GetEnvironmentVariable("ULTIDEM_CLIENT_SECRET") ?? "";
var port = Environment.GetEnvironmentVariable("PORT") ?? "4012";
// The verifier sidecar (../verifier-sidecar): the Node process that runs
// @ultidem/sdk's verifySignInPresentation for this app. Loopback (or the
// compose-internal hostname) only — it is this app's trust root for the
// direct sign-in.
var verifierUrl = (Environment.GetEnvironmentVariable("ULTIDEM_VERIFIER_URL") ?? "http://127.0.0.1:4100")
    .TrimEnd('/');

// This app's canonical site origin — must byte-match the page's
// window.location.origin: it must be a client-binding origin, every proof
// is bound to it, and the extension refuses a request for any other origin.
var appOrigin = CanonicalOrigin(Environment.GetEnvironmentVariable("APP_BASE_URL") ?? $"http://localhost:{port}");

var redirectUri = $"{appOrigin}/callback";
var secure = appOrigin.StartsWith("https:");
var cookiePolicy = secure ? CookieSecurePolicy.Always : CookieSecurePolicy.SameAsRequest;

// What the direct sign-in asks for beyond the (implicit) identity credential.
// `identity:core` is always proven and never listed. Facts are named by their
// published definition's `name` and value names; the sidecar's POST /entries
// turns them into the wire form (fact IDs + slot names). `disclose: []` would
// prove a verified email exists without learning it; `maxAgeDays` also
// discloses the month the address was verified and bounds its age. An age
// threshold is {"fact":"age","disclose":["over_18"]}, a citizenship
// {"fact":"citizen_gb","disclose":["citizen"]}.
var signInFacts = new List<Dictionary<string, object?>>
{
    new() { ["fact"] = "email", ["disclose"] = new[] { "email" }, ["maxAgeDays"] = 365 },
};

// Wire-contract ceiling for a presentation body (64 KB) plus envelope slack.
const int PresentationBodyLimit = 80 * 1024;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls($"http://0.0.0.0:{port}");

builder.Services.AddMemoryCache();
builder.Services
    .AddAuthentication(options =>
    {
        options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        options.DefaultChallengeScheme = OpenIdConnectDefaults.AuthenticationScheme;
    })
    .AddCookie(options =>
    {
        options.Events.OnSigningIn = AgeCheck.NewSession;
        options.Events.OnSigningOut = AgeCheck.EndSession;
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.Cookie.SecurePolicy = cookiePolicy;
    })
    .AddOpenIdConnect(AgeCheck.Scheme, options =>
    {
        ConfigureOidc(options);
        AgeCheck.Configure(options, redirectUri);
    })
    .AddOpenIdConnect(options =>
    {
        ConfigureOidc(options);
        options.GetClaimsFromUserInfoEndpoint = true;
        options.Scope.Add("profile");
        options.Scope.Add("email");
        options.ClaimActions.MapUniqueJsonKey("given_name", "given_name");
        options.ClaimActions.MapUniqueJsonKey("family_name", "family_name");
        options.ClaimActions.MapUniqueJsonKey("email", "email");
        options.Events = new OpenIdConnectEvents
        {
            OnRedirectToIdentityProvider = context =>
            {
                context.ProtocolMessage.RedirectUri = redirectUri;
                return Task.CompletedTask;
            },
            OnRemoteFailure = context =>
            {
                context.HandleResponse();
                context.Response.StatusCode = StatusCodes.Status400BadRequest;
                return context.Response.WriteAsync("Sign-in failed");
            },
            OnUserInformationReceived = context =>
            {
                var info = context.User.RootElement;
                var subject = context.Principal?.FindFirst("sub")?.Value;
                if (string.IsNullOrEmpty(subject) || info.ValueKind != JsonValueKind.Object
                    || !info.TryGetProperty("sub", out var sub) || sub.ValueKind != JsonValueKind.String
                    || sub.GetString() != subject)
                {
                    context.Fail("Invalid UserInfo");
                    return Task.CompletedTask;
                }
                var claims = context.Principal!.Claims
                    .GroupBy(c => c.Type).ToDictionary(g => g.Key, g => (object)g.First().Value);
                LogUltidemSignIn(claims);
                return Task.CompletedTask;
            },
        };
    });

void ConfigureOidc(OpenIdConnectOptions options)
{
    options.Authority = issuer;
    // https only, except an IdP on this machine (one under development,
    // or the stand-in IdP of the CI round-trip test): plain http is
    // accepted for loopback and nothing else.
    options.RequireHttpsMetadata = !(Uri.TryCreate(issuer, UriKind.Absolute, out var issuerUri)
        && issuerUri.Scheme == "http" && issuerUri.IsLoopback);
    options.ClientId = clientId;
    options.ClientSecret = clientSecret;
    options.ResponseType = "code"; // + PKCE, which the handler adds by default
    options.ResponseMode = "query";
    // Keep the authorization parameters in the browser redirect even if discovery advertises PAR.
    options.PushedAuthorizationBehavior = PushedAuthorizationBehavior.Disable;
    options.NonceCookie.SameSite = options.CorrelationCookie.SameSite = SameSiteMode.Lax;
    options.NonceCookie.SecurePolicy = options.CorrelationCookie.SecurePolicy = cookiePolicy;
    options.CallbackPath = "/callback"; // register {APP_BASE_URL}/callback
    // Keep the tokens out of the auth cookie: an ML-DSA-87 ID token is
    // several KB, and this app never reads them back after sign-in.
    options.SaveTokens = false;
    // Keep the standard OIDC claim names (sub, email, given_name, …).
    // Without this the handler renames them to legacy SOAP-era URIs like
    // http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress.
    options.MapInboundClaims = false;
    options.TokenValidationParameters.NameClaimType = "name";
    // ML-DSA-87: the sidecar checks the signature (SidecarIdToken.cs).
    options.TokenValidationParameters.SignatureValidator = SidecarIdToken.Validator(verifierUrl, clientId);
    options.Scope.Clear();
    options.Scope.Add("openid");
}
builder.Services.PostConfigure<OpenIdConnectOptions>(AgeCheck.Scheme,
    options => options.StateDataFormat = new AgeStateFormat(options.StateDataFormat));
builder.Services.AddAuthorization();
builder.Services.AddHttpClient();
// Pending presentation requests, keyed by their single-use nonce. Every request
// carries this app's client binding: subjects are keyed on the client, and the
// extension only accepts a client the IdP binds to this origin.
builder.Services.AddSingleton(sp => new ClientBindingCache(
    sp.GetRequiredService<IHttpClientFactory>(), issuer, clientId, clientSecret));
builder.Services.AddSingleton(sp => new PresentationRequestStore(
    sp.GetRequiredService<ClientBindingCache>(), sp.GetRequiredService<IHttpClientFactory>(), verifierUrl));

var app = builder.Build();

// The provider's origin, for the button's Inline mode (one-signin-inline.js):
// the sign-in page in the frame is obeyed only when it comes from here.
var issuerOrigin = System.Net.WebUtility.HtmlEncode(new Uri(issuer).GetLeftPart(UriPartial.Authority));

// Serves wwwroot/extension-signin.js and one-signin-inline.js. Registered before the auth
// middleware — like /signin/*, it needs no session.
app.UseStaticFiles();
app.UseAuthentication();
app.UseAuthorization();
AgeCheck.Map(app, appOrigin, VerifyWithSidecar, ReadLimitedAsync, PresentationBodyLimit);

app.MapGet("/", (HttpContext http) =>
    http.User.Identity?.IsAuthenticated == true
        ? Results.Redirect("/profile")
        : Results.Content(Page($"""
            <h1>One + ASP.NET Core</h1>
            <p data-one-signin issuer="{issuerOrigin}"><a class="one-signin" href="/login"><span class="one-signin__mark" aria-hidden="true"></span>Sign in with One</a> (standard OIDC redirect)</p>
            <hr>
            <h2>Or: sign in directly with the browser extension</h2>
            <p>No redirect. This server mints a presentation request with a
            single-use nonce; the One extension answers with zero-knowledge
            proofs over the credentials it holds, bound to this origin and that
            request; the verifier sidecar checks them offline. The <code>sub</code>
            is the user's pseudonym for this app — the same one the OAuth flow
            yields, and other apps receive different pseudonyms.</p>
            <button id="ext-signin">Sign in with the One extension</button>
            <p id="ext-status" role="status" aria-live="polite"></p>
            <div id="ext-result" aria-live="polite"></div>
            <script src="/extension-signin.js"></script>
            <script src="/one-signin-inline.js" defer></script>
            """), "text/html"));

app.MapGet("/login", () => Results.Challenge(
    new AuthenticationProperties { RedirectUri = "/profile" },
    [OpenIdConnectDefaults.AuthenticationScheme]));

app.MapGet("/profile", (HttpContext http) =>
{
    if (http.User.Identity?.IsAuthenticated != true)
        return Results.Redirect("/");

    var claims = http.User.Claims.GroupBy(c => c.Type).ToDictionary(g => g.Key, g => (object)g.First().Value);
    var json = JsonSerializer.Serialize(claims,
        new JsonSerializerOptions { WriteIndented = true });
    var email = http.User.FindFirstValue("email");
    // MapInboundClaims = false keeps the raw JWT claim name, so "sub" is
    // present as-is (not renamed to ClaimTypes.NameIdentifier).
    var sub = http.User.FindFirstValue("sub") ?? "";
    // An email claim is only ever released from a valid proof over the email fact, so
    // its presence IS the verification; there is no email_verified flag. See
    // ../ACCOUNT-VERIFICATION.md.
    var emailHtml = email is null ? "" :
        $"&lt;{HtmlEncode(email)}&gt; <span style=\"color:green\">(verified by credential)</span>";
    return Results.Content(Page($"""
        <h1>Signed in</h1>
        <p><strong>{HtmlEncode(DisplayName(claims))}</strong>
           {emailHtml}</p>
        <h2>Claims One returned</h2>
        <pre>{HtmlEncode(json)}</pre>
        <one-age></one-age><script src="/age.js"></script>
        <form action="/logout" method="post"><button>Log out</button></form>
        <hr>
        <h2>Same subject, no redirect</h2>
        <p>Your OAuth <code>sub</code> is <code>{HtmlEncode(sub)}</code>. Sign in again with
        the browser extension directly — a fresh presentation, verified
        offline, bound to this request — and watch
        the same <code>sub</code> come back. A match is also a live possession
        proof: the holder of this pseudonym is present right now (the step-up
        / recovery primitive).</p>
        <button id="ext-signin" data-oauth-sub="{HtmlEncode(sub)}">Prove it's the same subject</button>
        <p id="ext-status" role="status" aria-live="polite"></p>
        <div id="ext-result" aria-live="polite"></div>
        <script src="/extension-signin.js"></script>
        """), "text/html");
}).RequireAuthorization();

// ---- Direct sign-in via an anonymous-credential PRESENTATION ----
//
// POST /signin/request mints a v2 presentation request — this site's
// canonical origin, this app's client binding (fetched from the IdP with the
// client credentials, cached), a fresh single-use nonce, and the request
// entries for the facts to ask for (from the sidecar's POST /entries) — and
// remembers it. 503 when the binding or the fact definitions are unavailable.
// The extension shows the user one consent row per requested credential, then
// generates one zero-knowledge proof per credential (plus the mandatory
// identity proof), each bound to the origin, the nonce and the request hash.
//
// POST /signin/verify takes the stored request (consuming the nonce) and hands
// {request, presentation, origin} to the verifier sidecar, which runs
// @ultidem/sdk's verifySignInPresentation. What comes back is this app's
// pseudonym `sub` and the disclosed values (credentials named by fact, values
// by value name) — a shared email can link accounts.
//
// Require JSON and bind the pending request to the browser that asked.
static bool ValidHeaders(HttpRequest request) =>
    string.Equals(request.ContentType?.Split(';')[0].Trim(), "application/json", StringComparison.OrdinalIgnoreCase);

app.MapPost("/signin/request", async (HttpContext http, PresentationRequestStore requests) =>
{
    if (!ValidHeaders(http.Request)) return Results.BadRequest();
    var raw = await ReadLimitedAsync(http.Request.Body, PresentationBodyLimit);
    if (raw is null) return Results.BadRequest();
    try
    {
        using var input = JsonDocument.Parse(raw);
        if (input.RootElement.ValueKind != JsonValueKind.Object) return Results.BadRequest();
    }
    catch (JsonException) { return Results.BadRequest(); }
    // Minted SERVER-side and single-use. A page-built request would prove
    // nothing: the point is that this server knows it asked for this sign-in.
    try
    {
        var request = await requests.MintAsync(appOrigin, signInFacts);
        http.Response.Cookies.Append("presentation", (string)request["nonce"]!, new CookieOptions
        {
            HttpOnly = true, SameSite = SameSiteMode.Lax, Secure = secure, MaxAge = TimeSpan.FromMinutes(5)
        });
        return Results.Json(new { request });
    }
    catch (SignInUnavailableException ex)
    {
        Console.WriteLine($"presentation request not minted: {ex.Message}");
        return Results.Json(new { error = ex.Code }, statusCode: 503);
    }
});

app.MapPost("/signin/verify", async (HttpContext http, PresentationRequestStore requests,
    IHttpClientFactory httpFactory) =>
{
    if (!ValidHeaders(http.Request)) return Results.BadRequest();
    // The wire contract's 64 KB presentation ceiling plus envelope slack,
    // enforced on the bytes actually READ: an oversized body stops the read
    // rather than being parsed off an unbounded stream, and never reaches any
    // cryptography.
    var raw = await ReadLimitedAsync(http.Request.Body, PresentationBodyLimit);
    if (raw is null)
        return Results.Json(Rejected("PRESENTATION_TOO_LARGE"));
    JsonDocument bodyDoc;
    try
    {
        bodyDoc = JsonDocument.Parse(new ReadOnlyMemory<byte>(raw));
    }
    catch (JsonException)
    {
        return Results.BadRequest(Rejected("MALFORMED_PRESENTATION"));
    }
    using var body = bodyDoc;
    if (body.RootElement.ValueKind != JsonValueKind.Object) return Results.BadRequest();
    var nonce = body.RootElement.TryGetProperty("nonce", out var nonceEl) &&
        nonceEl.ValueKind == JsonValueKind.String ? nonceEl.GetString() : null;

    // Consume first: whatever happens next, this nonce is spent.
    var request = nonce == http.Request.Cookies["presentation"] ? requests.Take(nonce) : null;
    if (request is null)
        return Results.Json(Rejected("NONCE_UNKNOWN_OR_REPLAYED"));

    var presentation = body.RootElement.TryGetProperty("presentation", out var presEl)
        ? presEl.Clone() : default;
    var result = await VerifyWithSidecar(httpFactory, request, presentation);
    if (result is null || !result.RootElement.TryGetProperty("ok", out var okEl) || okEl.ValueKind != JsonValueKind.True
        || !result.RootElement.TryGetProperty("sub", out var subEl) || subEl.ValueKind != JsonValueKind.String)
    {
        // Stable SDK reason codes — fine to log; keep the user-facing message
        // generic.
        var reason = result is null ? "VERIFIER_UNAVAILABLE"
            : result.RootElement.TryGetProperty("reason", out var r) && r.ValueKind == JsonValueKind.String
                ? r.GetString()! : "INVALID_PROOF";
        result?.Dispose();
        Console.WriteLine($"direct sign-in rejected: {reason}");
        return Results.Json(Rejected(reason));
    }

    using var verdict = result;
    var sub = subEl.GetString()!;
    // Each credential carries its definition's `name` and `label` and its
    // disclosed values keyed by value name (`email`, `over_18`); the sidecar's
    // top-level `email` is the `email` fact's value, or null.
    var credentials = new List<JsonElement>();
    if (verdict.RootElement.TryGetProperty("credentials", out var credsEl) && credsEl.ValueKind == JsonValueKind.Array)
    {
        foreach (var c in credsEl.EnumerateArray())
        {
            credentials.Add(c.Clone());
        }
    }
    var email = verdict.RootElement.TryGetProperty("email", out var emailEl)
        && emailEl.ValueKind == JsonValueKind.String ? emailEl.GetString() : null;
    // `omitted` lists requested entries (each as its accept-set of fact IDs)
    // the user declined or does not hold — indistinguishable by design.
    // Sign-in never depends on them, but anything that DOES (an email-gated
    // feature, an age gate) must check this list (or `credentials`) before
    // proceeding. `ok` alone is not "everything was proven".
    var omitted = new List<JsonElement>();
    if (verdict.RootElement.TryGetProperty("omitted", out var omittedEl) && omittedEl.ValueKind == JsonValueKind.Array)
        omitted.AddRange(omittedEl.EnumerateArray().Select(o => o.Clone()));

    Console.WriteLine("======= Sign in with One, direct (presentation) =======");
    Console.WriteLine($"sub          : {sub}");
    if (Environment.GetEnvironmentVariable("DEBUG_CLAIMS") == "1") Console.WriteLine(JsonSerializer.Serialize(credentials));

    // This IS a sign-in: an app would mint its session here, keyed on `sub`.
    return Results.Json(new Dictionary<string, object?>
    {
        ["verified"] = true,
        ["sub"] = sub,
        ["email"] = email,
        ["credentials"] = credentials,
        ["omitted"] = omitted,
    });
});

app.MapPost("/logout", async (HttpContext http) =>
{
    if (http.Request.HasJsonContentType()) return Results.BadRequest();
    // Ultidem is sessionless — logout clears the cookie and its age session.
    await http.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    return Results.Redirect("/");
});

Console.WriteLine($"Sign in with One ASP.NET Core example: {appOrigin}");
Console.WriteLine($"Registered redirect URI must be: {redirectUri}");
Console.WriteLine($"Presentation verifier: {verifierUrl}");
app.Run();

// --- Direct sign-in helpers -------------------------------------------------

// POST {request, presentation, origin} to the sidecar, which runs
// @ultidem/sdk's verifySignInPresentation. Returns its JSON verdict, or null
// on any transport failure — fail closed, never accept a sign-in the verifier
// did not confirm.
async Task<JsonDocument?> VerifyWithSidecar(IHttpClientFactory httpFactory,
    Dictionary<string, object?> request, JsonElement presentation)
{
    try
    {
        var payload = JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["request"] = request,
            ["presentation"] = presentation,
            ["origin"] = appOrigin,
        });
        var client = httpFactory.CreateClient();
        client.Timeout = TimeSpan.FromSeconds(10);
        var response = await client.PostAsync($"{verifierUrl}/verify",
            new StringContent(payload, Encoding.UTF8, "application/json"));
        if (!response.IsSuccessStatusCode)
            return null;
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync());
    }
    catch
    {
        return null;
    }
}

static Dictionary<string, object?> Rejected(string reason) =>
    new() { ["verified"] = false, ["reason"] = reason };

// scheme://host[:port], lowercased, no path, no credentials — the origin the
// proof is bound to. Must byte-match the page's
// window.location.origin.
//
// https, or http ONLY for loopback (localhost, 127.0.0.1, [::1]) and *.onion:
// the same rule as the SDK's canonicalOrigin and the IdP's
// origin policy. Ultidem mints no pseudonym for
// http://app.example.com, so a site configured that way fails HERE — this runs
// before the host is built, so the app refuses to start — rather than at its
// users' first sign-in.
static string CanonicalOrigin(string baseUrl)
{
    if (!Uri.TryCreate(baseUrl, UriKind.Absolute, out var uri)
        || (uri.Scheme != "http" && uri.Scheme != "https") || uri.Host.Length == 0
        || !string.IsNullOrEmpty(uri.UserInfo))
        throw new ArgumentException($"APP_BASE_URL is not an origin: {baseUrl}");
    // Uri.Host keeps the brackets on an IPv6 literal, which is what an origin
    // wants; compare the bare form against the loopback set.
    var host = uri.Host.ToLowerInvariant();
    var bare = host.StartsWith('[') && host.EndsWith(']') ? host[1..^1] : host;
    var loopback = bare is "localhost" or "127.0.0.1" or "::1";
    if (uri.Scheme == "http" && !loopback && !host.EndsWith(".onion", StringComparison.Ordinal))
        throw new ArgumentException(
            $"APP_BASE_URL must be https; http is accepted only for loopback and .onion: {baseUrl}");
    var origin = $"{uri.Scheme}://{host}";
    return uri.IsDefaultPort ? origin : $"{origin}:{uri.Port}";
}

// Read a request body, stopping at the first byte past `limit` and returning
// null then.
//
// The ceiling has to be enforced on the bytes actually READ. Content-Length is
// attacker-authored and a chunked body has none, so trusting the header bounds
// nothing; and parsing straight off the stream would let an endless body run
// the process out of memory. This is the io.LimitReader contract from the Go
// example.
static async Task<byte[]?> ReadLimitedAsync(Stream stream, int limit)
{
    var buffer = new byte[8192];
    using var body = new MemoryStream();
    while (body.Length <= limit)
    {
        // Never ask for more than the unused budget plus the one byte whose
        // arrival proves the body is over the limit.
        var want = (int)Math.Min(buffer.Length, limit - body.Length + 1);
        var read = await stream.ReadAsync(buffer.AsMemory(0, want));
        if (read == 0) return body.ToArray();
        body.Write(buffer, 0, read);
    }
    return null;
}

// The `name` claim is optional — compose it from given/family when absent.
// The cookie handler maps claims to ClaimTypes.* URIs; check both spellings.
static string DisplayName(Dictionary<string, object> claims)
{
    string? Get(params string[] keys) =>
        keys.Select(k => claims.GetValueOrDefault(k)?.ToString())
            .FirstOrDefault(v => !string.IsNullOrEmpty(v));

    var name = Get("name", ClaimTypes.Name);
    if (!string.IsNullOrEmpty(name)) return name;
    var composed = string.Join(' ', new[]
    {
        Get("given_name", ClaimTypes.GivenName),
        Get("family_name", ClaimTypes.Surname),
    }.Where(part => !string.IsNullOrEmpty(part)));
    return composed.Length > 0 ? composed : "(no name shared)";
}

static void LogUltidemSignIn(Dictionary<string, object> claims)
{
    string Shown(params string[] keys)
    {
        var value = keys.Select(k => claims.GetValueOrDefault(k)?.ToString())
            .FirstOrDefault(v => !string.IsNullOrEmpty(v));
        return value ?? "(not shared)";
    }

    Console.WriteLine("================ Sign in with One ================");
    Console.WriteLine($"sub          : {Shown("sub", ClaimTypes.NameIdentifier)}");
    if (Environment.GetEnvironmentVariable("DEBUG_CLAIMS") != "1") return;
    Console.WriteLine($"name         : {DisplayName(claims)}");
    Console.WriteLine($"given_name   : {Shown("given_name", ClaimTypes.GivenName)}");
    Console.WriteLine($"family_name  : {Shown("family_name", ClaimTypes.Surname)}");
    // An email claim is only ever released from a valid proof over the email fact, so
    // its presence is the verification; there is no email_verified flag.
    Console.WriteLine($"email        : {Shown("email", ClaimTypes.Email)}");
    Console.WriteLine("--- all claims ---");
    Console.WriteLine(JsonSerializer.Serialize(claims,
        new JsonSerializerOptions { WriteIndented = true }));
    Console.WriteLine("=================================================");
}

static string Page(string body) => $"""
    <!doctype html><meta charset="utf-8"><title>One ASP.NET Core example</title><link rel="stylesheet" href="/one-signin.css">
    <body style="font-family: system-ui; max-width: 40rem; margin: 4rem auto;">
    {body}
    </body>
    """;
