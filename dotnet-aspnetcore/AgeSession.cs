using System.Text.Json;
using System.Text.Json.Serialization;

internal sealed class AgeSession(string subject)
{
    internal record Proof(string Level, long Exp, string Evidence);
    internal record Result(Proof? Proof, [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Reason);
    internal record Pending<T>(T Request, bool Low)
    {
        public long Expires { get; } = Now + 300;
    }

    private static long Now => DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    private readonly Lock gate = new();
    private Pending<string>? auth;
    private Pending<Dictionary<string, object?>>? direct;
    private Proof? proof;
    private string? reason;

    public void Start(string nonce, bool low)
    {
        lock (gate) auth = new(nonce, low);
    }

    public Pending<string>? TakeAuth(string? nonce)
    {
        lock (gate)
        {
            if (auth is not { } saved || nonce != saved.Request) return null;
            auth = null;
            return saved.Expires > Now ? saved : null;
        }
    }

    public void Start(Dictionary<string, object?> request, bool low)
    {
        lock (gate) direct = new(request, low);
    }

    public Pending<Dictionary<string, object?>>? TakeDirect(string? nonce)
    {
        lock (gate)
        {
            if (direct is not { } saved || nonce != (string)saved.Request["nonce"]!) return null;
            direct = null;
            return saved.Expires > Now ? saved : null;
        }
    }

    public Result Current()
    {
        lock (gate)
        {
            if (proof?.Exp <= Now) proof = null;
            return new(proof, reason);
        }
    }

    public Result Error(string code)
    {
        lock (gate)
        {
            reason = code;
            return Current();
        }
    }

    private static int Rank(string? level) => level switch { "high" => 3, "substantial" => 2, "low" => 1, _ => 0 };

    private Result Save(string level, long exp, bool low, string? fact = null)
    {
        lock (gate)
        {
            var now = Now;
            if (Rank(level) < (low ? 1 : 2) || exp <= now) return Error(low ? "NOT_PROVEN_OPTIONAL" : "NOT_PROVEN");
            reason = null;
            if (proof is null || proof.Exp <= now || Rank(level) >= Rank(proof.Level))
            {
                var evidence = level != "low" ? ", from a passport or wallet licence" : fact switch
                {
                    "age_estimate" => ", from an age estimate",
                    "age" or "age_low" => ", from a less certain document check",
                    _ => ", from an estimate or a less certain document check (such as a physical licence)"
                };
                proof = new(level, Math.Min(exp, now + 600), evidence);
            }
            return Current();
        }
    }

    internal static JsonElement Field(JsonElement obj, string key) =>
        obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(key, out var value) ? value : default;

    internal static string Text(JsonElement obj, string key) =>
        Field(obj, key) is { ValueKind: JsonValueKind.String } value ? value.GetString()! : "";

    public void Token(JsonElement token, bool low)
    {
        if (Text(token, "sub") != subject) { Error("SUBJECT_NOT_SIGNED_IN_USER"); return; }
        var groups = Field(token, "verified_claims");
        string best = "";
        foreach (var group in groups.ValueKind == JsonValueKind.Array ? groups.EnumerateArray().ToArray() : [groups])
        {
            var level = Text(Field(group, "verification"), "assurance_level");
            if (Field(Field(group, "claims"), "age_over_18").ValueKind == JsonValueKind.True && Rank(level) > Rank(best))
                best = level;
        }
        Save(best, token.GetProperty("exp").GetInt64(), low);
    }

    public Result Presentation(Pending<Dictionary<string, object?>> pending, JsonElement verdict)
    {
        if (Field(verdict, "ok").ValueKind != JsonValueKind.True)
            return Error(Text(verdict, "reason") is { Length: > 0 } reasonCode ? reasonCode : "INVALID_PROOF");
        if (Text(verdict, "sub") != subject) return Error("SUBJECT_NOT_SIGNED_IN_USER");
        var rows = (JsonElement)pending.Request["credentials"]!;
        if (rows.GetArrayLength() != 1 || Field(verdict, "credentials") is not { ValueKind: JsonValueKind.Array } credentials)
            return Error(pending.Low ? "NOT_PROVEN_OPTIONAL" : "NOT_PROVEN");
        var facts = rows[0].GetProperty("facts");
        foreach (var c in credentials.EnumerateArray())
        {
            var name = Text(c, "name");
            if ((name == "age" || pending.Low && name is "age_low" or "age_estimate")
                && facts.EnumerateArray().Any(id => id.ValueEquals(Text(c, "fact")))
                && Field(Field(c, "disclosed"), "over_18") is { ValueKind: JsonValueKind.Number } answer
                && answer.GetDouble() == 1 && Field(c, "exp") is { ValueKind: JsonValueKind.Number } expiry
                && expiry.TryGetInt64(out var exp))
                return Save(Text(c, "assuranceLevel"), exp, pending.Low, name);
        }
        return Error(pending.Low ? "NOT_PROVEN_OPTIONAL" : "NOT_PROVEN");
    }
}
