using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.Caching.Memory;

// The two handlers share the registered callback. Keep the framework's
// protected state intact and prefix it only for routing.
internal sealed class AgeStateFormat(ISecureDataFormat<AuthenticationProperties> inner)
    : ISecureDataFormat<AuthenticationProperties>
{
    public string Protect(AuthenticationProperties data) => Protect(data, null);
    public string Protect(AuthenticationProperties data, string? purpose) => "age." + inner.Protect(data, purpose);
    public AuthenticationProperties? Unprotect(string? state) => Unprotect(state, null);
    public AuthenticationProperties? Unprotect(string? state, string? purpose) =>
        state?.StartsWith("age.", StringComparison.Ordinal) == true ? inner.Unprotect(state[4..], purpose) : null;
}

internal static class AgeCheck
{
    public const string Scheme = "Age";
    private const string SessionKey = "age.session";
    private static IMemoryCache Cache(HttpContext http) => http.RequestServices.GetRequiredService<IMemoryCache>();

    // The encrypted cookie holds only a per-login handle. Concurrent requests
    // share one server object, including during the OIDC handler's callback.
    public static Task NewSession(CookieSigningInContext context)
    {
        var key = PresentationRequestStore.MintNonce();
        context.Properties.Items[SessionKey] = key;
        Cache(context.HttpContext).Set(key, new AgeSession(context.Principal!.FindFirstValue("sub")!),
            new MemoryCacheEntryOptions { SlidingExpiration = context.Options.ExpireTimeSpan });
        return Task.CompletedTask;
    }

    private static async Task<AgeSession?> Session(HttpContext http)
    {
        var login = await http.AuthenticateAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        return login.Properties?.Items.TryGetValue(SessionKey, out var key) == true && key != null
            ? Cache(http).Get<AgeSession>(key) : null;
    }

    public static async Task EndSession(CookieSigningOutContext context)
    {
        var login = await context.HttpContext.AuthenticateAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        if (login.Properties?.Items.TryGetValue(SessionKey, out var key) == true && key != null)
            Cache(context.HttpContext).Remove(key);
    }

    public static void Configure(OpenIdConnectOptions options, string redirectUri)
    {
        options.GetClaimsFromUserInfoEndpoint = false;
        options.Events = new OpenIdConnectEvents
        {
            OnRedirectToIdentityProvider = async context =>
            {
                var session = await Session(context.HttpContext);
                if (session == null) { context.HandleResponse(); context.Response.StatusCode = 401; return; }
                var message = context.ProtocolMessage;
                bool low = context.Request.Query["allowLowAge"] == "1";
                var verification = new Dictionary<string, object?> { ["trust_framework"] = null };
                if (low) verification["assurance_level"] = new { values = new[] { "low", "substantial", "high" } };
                var verified_claims = new { verification, claims = new { age_over_18 = (object?)null } };
                message.SetParameter("claims", JsonSerializer.Serialize(new { id_token = new { verified_claims } }));
                message.Prompt = "consent";
                message.RedirectUri = redirectUri;
                context.Properties.Items["age.nonce"] = message.Nonce;
                session.Start(message.Nonce, low);
            },
            OnMessageReceived = async context =>
            {
                var state = context.Request.Query["state"].ToString();
                if (!state.StartsWith("age.", StringComparison.Ordinal)) { context.SkipHandler(); return; }
                var session = await Session(context.HttpContext);
                if (session == null) { context.HandleResponse(); context.Response.StatusCode = 401; return; }
                var properties = context.Options.StateDataFormat.Unprotect(state);
                var pending = properties?.Items.TryGetValue("age.nonce", out var nonce) == true
                    ? session.TakeAuth(nonce) : null;
                if (pending == null || context.ProtocolMessage.Error != null)
                {
                    session.Error(pending != null && context.ProtocolMessage.Error == "access_denied"
                        ? "DECLINED" : "REQUEST_EXPIRED");
                    context.HandleResponse();
                    context.Response.Redirect("/profile");
                    return;
                }
                context.HttpContext.Items[Scheme] = (session, pending);
            },
            OnTokenValidated = context =>
            {
                // Protocol validation (including nonce) finishes after this event.
                context.HttpContext.Items["age.token"] = context.SecurityToken.Payload;
                return Task.CompletedTask;
            },
            OnTicketReceived = context =>
            {
                // Finish before the remote handler can sign in the age principal.
                context.HandleResponse();
                var (session, pending) = ((AgeSession, AgeSession.Pending<string>))context.HttpContext.Items[Scheme]!;
                var token = JsonSerializer.SerializeToElement(context.HttpContext.Items["age.token"]);
                if (AgeSession.Text(token, "nonce") == pending.Request) session.Token(token, pending.Low);
                else session.Error("REQUEST_EXPIRED");
                context.Response.Redirect("/profile");
                return Task.CompletedTask;
            },
            OnRemoteFailure = async context =>
            {
                context.HandleResponse();
                (await Session(context.HttpContext))?.Error("REQUEST_EXPIRED");
                context.Response.Redirect("/profile");
            }
        };
    }

    public static void Map(WebApplication app, string origin,
        Func<IHttpClientFactory, Dictionary<string, object?>, JsonElement, Task<JsonDocument?>> verify,
        Func<Stream, int, Task<byte[]?>> read, int limit)
    {
        var group = app.MapGroup("/age");
        group.AddEndpointFilter(async (context, next) =>
        {
            var http = context.HttpContext;
            http.Response.Headers.CacheControl = "no-store";
            if (await Session(http) is not { } session) return Results.Unauthorized();
            http.Items[SessionKey] = session;
            return await next(context);
        });
        static AgeSession Current(HttpContext http) => (AgeSession)http.Items[SessionKey]!;
        group.MapGet("", () => Results.Challenge(authenticationSchemes: [Scheme]));
        group.MapGet("/result", (HttpContext http) => Results.Json(Current(http).Current()));

        async Task<IResult> Direct(HttpContext http, PresentationRequestStore requests, IHttpClientFactory factory)
        {
            var session = Current(http);
            if (!http.Request.HasJsonContentType() || await read(http.Request.Body, limit) is not { } raw)
                return Results.BadRequest();
            try
            {
                using var doc = JsonDocument.Parse(raw);
                var body = doc.RootElement;
                if (body.ValueKind != JsonValueKind.Object) return Results.BadRequest();
                if (http.Request.Path == "/age/request")
                {
                    bool low = AgeSession.Field(body, "allowLowAge").ValueKind == JsonValueKind.True;
                    var request = await requests.BuildAsync(origin, [new() {
                        ["fact"] = "age", ["disclose"] = new[] { "over_18" }, ["allowLowAge"] = low
                    }]);
                    session.Start(request, low);
                    return Results.Json(new { request });
                }
                var pending = session.TakeDirect(AgeSession.Text(body, "nonce"));
                if (pending == null) return Results.Json(new { reason = "NONCE_UNKNOWN_OR_REPLAYED" });
                using var verdict = await verify(factory, pending.Request, AgeSession.Field(body, "presentation"));
                if (verdict == null) return Results.Json(new { reason = "SERVICE_UNAVAILABLE" }, statusCode: 503);
                return Results.Json(session.Presentation(pending, verdict.RootElement));
            }
            catch (JsonException) { return Results.BadRequest(); }
            catch (SignInUnavailableException ex)
            {
                if (ex.Reason == "UNKNOWN_FACT") return Results.Json(new { reason = "no_checks_available" });
                return Results.Json(new { reason = "SERVICE_UNAVAILABLE" }, statusCode: 503);
            }
        }
        group.MapPost("/request", Direct);
        group.MapPost("/verify", Direct);
    }
}
