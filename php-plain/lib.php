<?php
// Shared helpers for the Ultidem PHP example.
//
// Library choice: league/oauth2-client for the flow (with built-in PKCE).
// Ultidem signs ID tokens with ML-DSA-87 (`alg: "ML-DSA-87"`) and
// nothing classical beside it, which no PHP JOSE library verifies yet; the
// ../verifier-sidecar process checks the ID token against the provider JWKS
// with @ultidem/sdk (POST /token), as it checks the direct sign-in.
//
// The direct sign-in is an anonymous-credential PRESENTATION: BBS
// zero-knowledge proofs the ../verifier-sidecar process checks with
// @ultidem/sdk. This file's job is the relying party's half: mint the
// presentation request (v2: origin, client binding, nonce, fact entries) and
// keep its OWN copy, consume it exactly once, hand (request, presentation,
// origin) to the verifier, and read the pseudonym back. See the "Direct
// sign-in" section below.

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use League\OAuth2\Client\Provider\GenericProvider;

function issuer(): string
{
    return getenv('ULTIDEM_ISSUER_URI') ?: 'https://oauth.ultidem.com';
}

/**
 * The provider's origin, for the button's Inline mode (one-signin-inline.js):
 * the sign-in page in the frame is obeyed only when it comes from here.
 */
function issuerOrigin(): string
{
    $parts = parse_url(issuer());
    $origin = $parts['scheme'] . '://' . $parts['host'];
    return isset($parts['port']) ? $origin . ':' . $parts['port'] : $origin;
}

function appBaseUrl(): string
{
    return getenv('APP_BASE_URL') ?: 'http://localhost:4011';
}

/** Fetch + cache the discovery document for this request. */
function discovery(): array
{
    static $doc = null;
    if ($doc === null) {
        $json = file_get_contents(issuer() . '/.well-known/openid-configuration');
        if ($json === false) {
            throw new RuntimeException('Could not fetch the discovery document.');
        }
        $doc = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
    }
    return $doc;
}

// League handles OAuth state and PKCE. Both OIDC flows also bind the ID token.
function oidcNonce(): string
{
    return bin2hex(random_bytes(16));
}

function ultidemProvider(string $provider = GenericProvider::class): GenericProvider
{
    $discovery = discovery();
    return new $provider([
        'clientId' => getenv('ULTIDEM_CLIENT_ID') ?: '',
        'clientSecret' => getenv('ULTIDEM_CLIENT_SECRET') ?: '',
        // Must be registered verbatim on your Ultidem app.
        'redirectUri' => appBaseUrl() . '/login.php',
        'urlAuthorize' => $discovery['authorization_endpoint'],
        'urlAccessToken' => $discovery['token_endpoint'],
        'urlResourceOwnerDetails' => $discovery['userinfo_endpoint'],
        'scopes' => 'openid profile email',
        'scopeSeparator' => ' ',
        // Ultidem requires PKCE for all clients.
        'pkceMethod' => GenericProvider::PKCE_METHOD_S256,
    ]);
}

/**
 * Verify the ML-DSA-87 ID token through the verifier sidecar's /token: it
 * checks the signature against the provider JWKS, the issuer, this client as
 * audience, expiry, and that the token repeats the nonce the authorization
 * request carried. Used by the OAuth redirect flow (login.php).
 *
 * @throws RuntimeException on any verification failure, the sidecar's reason
 *         code as the message (an unreachable sidecar is VERIFIER_UNAVAILABLE).
 */
function verifyIdToken(string $idToken, string $nonce): array
{
    $body = json_encode([
        'token' => $idToken,
        'audience' => getenv('ULTIDEM_CLIENT_ID') ?: '',
        'nonce' => $nonce,
        'typ' => 'JWT',
    ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    $verdict = tokenVerdict(httpPostJson(verifierUrl() . '/token', $body));
    if (!$verdict['ok']) {
        throw new RuntimeException('ID token refused: ' . $verdict['reason']);
    }
    return $verdict['claims'];
}

/**
 * The sidecar's /token answer as ['ok' => true, 'claims' => array] or
 * ['ok' => false, 'reason' => string]. Anything but a confirmed token is a
 * refusal: fail closed.
 */
function tokenVerdict(array $resp): array
{
    if ($resp['status'] !== 200 || !is_array($resp['body'] ?? null)) {
        return ['ok' => false, 'reason' => 'VERIFIER_UNAVAILABLE'];
    }
    $data = $resp['body'];
    if (($data['ok'] ?? false) !== true || !is_array($data['claims'] ?? null)) {
        return ['ok' => false, 'reason' => (string) ($data['reason'] ?? 'TOKEN_SIGNATURE_INVALID')];
    }
    return ['ok' => true, 'claims' => $data['claims']];
}

/**
 * POST JSON and return ['status' => int, 'body' => array|null, 'raw' => string|false].
 * Pinned to HTTP/1.1: curl already defaults to HTTP/1.1 over plain http, but
 * we pin explicitly (mirroring the gotcha other language examples hit with
 * clients that attempt an h2c upgrade against a local dev service).
 */
function httpPostJson(string $url, string $jsonBody): array
{
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_POST => true,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
        CURLOPT_POSTFIELDS => $jsonBody,
        CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_1_1,
        CURLOPT_TIMEOUT => 10,
    ]);
    $raw = curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    $decoded = $raw !== false ? json_decode($raw, true) : null;
    return ['status' => $status, 'body' => is_array($decoded) ? $decoded : null, 'raw' => $raw];
}

/**
 * GET with HTTP Basic auth (JSON), returning
 * ['status' => int, 'body' => array|null, 'raw' => string|false].
 * Used for the client-binding fetch, with the same client credentials as the
 * token endpoint.
 */
function httpGetBasic(string $url, string $basicUser, string $basicPass): array
{
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HTTPHEADER => ['Accept: application/json'],
        CURLOPT_USERPWD => $basicUser . ':' . $basicPass,
        CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_1_1,
        CURLOPT_TIMEOUT => 10,
    ]);
    $raw = curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    $decoded = $raw !== false ? json_decode($raw, true) : null;
    return ['status' => $status, 'body' => is_array($decoded) ? $decoded : null, 'raw' => $raw];
}

// =====================================================================
// Direct sign-in via an anonymous-credential PRESENTATION.
//
// The user's One extension proves in zero knowledge that it holds
// credentials Ultidem issued, bound to this site's origin, to a server-minted
// single-use nonce and to the exact request, and discloses only what the
// request asked for. The subject this site receives is a pseudonym for this
// app's OAuth CLIENT (`sub = "nym_…"`) — the same value the OAuth redirect
// flow yields, and different for each registered client.
//
// The request ("v": 2) carries this app's CLIENT BINDING — a
// JWS the IdP signs listing this client's origins, fetched with the client
// credentials (clientBinding) — and the request entries for the facts it asks
// for. Facts (email, age, citizenship) are named on the wire by the digest of
// their definition document; the sidecar's POST /entries turns a fact's
// published name into that entry (requestEntries).
//
// The local sidecar uses the Node SDK for both steps. POST /entries maps
// fact names to signed slots. POST /verify checks the proofs against the
// saved request and trusted issuer keys. Keep the sidecar private.
// =====================================================================

/**
 * What the direct sign-in asks for beyond the (implicit) identity credential.
 * `identity:core` is always proven and never listed. Facts are named by their
 * published definition's `name` and value names; the sidecar turns them into
 * the wire form (fact IDs + slot names). `disclose: []` would prove a
 * verified email exists without learning it; `maxAgeDays` also discloses the
 * month the address was verified and bounds its age. An age threshold is
 * ['fact' => 'age', 'disclose' => ['over_18']], a citizenship
 * ['fact' => 'citizen_gb', 'disclose' => ['citizen']].
 */
const SIGN_IN_FACTS = [
    ['fact' => 'email', 'disclose' => ['email'], 'maxAgeDays' => 365],
];

/** The presentation request wire version this example mints. */
const PRESENTATION_VERSION = 2;

/**
 * A request could not be minted. getMessage() is the JSON error to return
 * with a 503: client_binding_unavailable or fact_definitions_unavailable.
 */
final class SignInUnavailable extends RuntimeException
{
    public function __construct(string $code, public readonly string $detail = '')
    {
        parent::__construct($code);
    }
}

/** Wire-contract ceiling for a presentation body (64 KB) plus envelope slack. */
const PRESENTATION_BODY_LIMIT = 80 * 1024;

/**
 * Read the request body, stopping at the first byte past $limit and returning
 * null then.
 *
 * The ceiling has to be enforced on the bytes actually READ. `CONTENT_LENGTH`
 * is attacker-authored and a chunked body has none, so trusting the header
 * bounds nothing; and `file_get_contents('php://input')` has already spent the
 * memory the ceiling exists to protect by the time you could measure it. This
 * is the io.LimitReader contract from the Go example.
 */
function readLimitedBody(int $limit = PRESENTATION_BODY_LIMIT): ?string
{
    $stream = fopen('php://input', 'rb');
    if ($stream === false) {
        return null;
    }
    try {
        return readLimitedStream($stream, $limit);
    } finally {
        fclose($stream);
    }
}

/**
 * The limiting itself, over any readable stream (so it is testable without a
 * request). Returns null at the first byte past $limit.
 *
 * @param resource $stream
 */
function readLimitedStream($stream, int $limit = PRESENTATION_BODY_LIMIT): ?string
{
    $body = '';
    while (strlen($body) <= $limit) {
        // One byte past the unused budget: reading it is what proves the body
        // is over the limit.
        $chunk = fread($stream, $limit - strlen($body) + 1);
        if ($chunk === false || $chunk === '') {
            return $body;
        }
        $body .= $chunk;
    }
    return null;
}

/** The verifier sidecar's base URL (loopback / compose-internal only). */
function verifierUrl(): string
{
    return rtrim(getenv('ULTIDEM_VERIFIER_URL') ?: 'http://127.0.0.1:4100', '/');
}

/**
 * scheme://host[:port], lowercased, no path, no credentials — the origin the
 * proof is bound to. Must byte-match the page's
 * window.location.origin.
 *
 * https, or http ONLY for loopback (localhost, 127.0.0.1, [::1]) and *.onion:
 * the same rule as the SDK's canonicalOrigin and the IdP's
 * origin policy. Ultidem mints no pseudonym for
 * http://app.example.com, so a site configured that way must fail HERE rather
 * than at its users' first sign-in.
 */
function canonicalOrigin(string $baseUrl): string
{
    $parts = parse_url($baseUrl);
    if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])
        || isset($parts['user']) || isset($parts['pass'])
        || !in_array(strtolower($parts['scheme']), ['http', 'https'], true)) {
        throw new RuntimeException('APP_BASE_URL is not an origin: ' . $baseUrl);
    }
    $scheme = strtolower($parts['scheme']);
    // parse_url keeps the brackets on an IPv6 literal, which is what an origin
    // wants; compare the bare form against the loopback set.
    $host = strtolower($parts['host']);
    $bare = trim($host, '[]');
    $loopback = in_array($bare, ['localhost', '127.0.0.1', '::1'], true);
    $onion = str_ends_with($host, '.onion');
    if ($scheme === 'http' && !$loopback && !$onion) {
        throw new RuntimeException(
            'APP_BASE_URL must be https; http is accepted only for loopback and .onion: ' . $baseUrl
        );
    }
    $origin = $scheme . '://' . $host;
    $default = $scheme === 'http' ? 80 : 443;
    if (isset($parts['port']) && $parts['port'] !== $default) {
        $origin .= ':' . $parts['port'];
    }
    return $origin;
}

/** This app's canonical site origin. Validated once, at first use. */
function appOrigin(): string
{
    static $origin = null;
    if ($origin === null) {
        $origin = canonicalOrigin(appBaseUrl());
    }
    return $origin;
}

// --- Client binding ---------------------------------------------------------
//
// Subjects are keyed on the OAuth client, not the origin, so the request names
// the client, and the extension refuses a client whose binding does not list
// the page's origin. Fetched from {issuer}/api/oauth/client-binding with the
// client credentials (HTTP Basic, like the token endpoint) and cached until an
// hour before it expires. PHP keeps nothing between requests, so the cache is
// a file in the system temp dir (keyed on issuer + client ID). A refresh that
// fails keeps serving the cached binding while it is still valid. The
// signature is checked by the extension and the verifier; here it is only
// decoded, to read `exp` and to catch a misconfigured issuer early.

/** Decode one base64url JWS segment as JSON; null when it is not. */
function b64urlJson(string $part): mixed
{
    $raw = base64_decode(strtr($part, '-_', '+/') . str_repeat('=', (4 - strlen($part) % 4) % 4), true);
    return $raw === false ? null : json_decode($raw, true);
}

/**
 * Check a fetched binding and return [client, expiresAt]. Throws
 * SignInUnavailable when it is not this client's or names another issuer.
 */
function clientFromBinding(mixed $binding, string $issuer, string $clientId): array
{
    $parts = is_string($binding) ? explode('.', $binding) : [];
    $payload = count($parts) === 3 ? b64urlJson($parts[1]) : null;
    if (!is_array($payload) || ($payload['sub'] ?? null) !== $clientId || !is_int($payload['exp'] ?? null)) {
        throw new SignInUnavailable('client_binding_unavailable', 'client binding invalid');
    }
    if (($payload['iss'] ?? null) !== $issuer) {
        throw new SignInUnavailable(
            'client_binding_unavailable',
            'client binding names issuer ' . var_export($payload['iss'] ?? null, true)
                . ", expected $issuer — check ULTIDEM_ISSUER_URI",
        );
    }
    return [['issuer' => $issuer, 'id' => $clientId, 'binding' => $binding], $payload['exp']];
}

/** This app's client binding, the request's `client` member: {issuer, id, binding}. */
function clientBinding(): array
{
    $issuer = rtrim(issuer(), '/');
    $clientId = getenv('ULTIDEM_CLIENT_ID') ?: '';
    $cacheFile = sys_get_temp_dir() . '/ultidem-client-binding-' . hash('sha256', "$issuer\0$clientId\0" . appOrigin()) . '.json';
    $now = time();
    $cached = is_file($cacheFile) ? json_decode((string) @file_get_contents($cacheFile), true) : null;
    if (!is_array($cached) || !is_array($cached['client'] ?? null) || !is_int($cached['expiresAt'] ?? null)) {
        $cached = null;
    }
    if ($cached !== null && $cached['expiresAt'] - 3600 > $now) {
        return $cached['client'];
    }
    try {
        $resp = httpGetBasic($issuer . '/api/oauth/client-binding', $clientId, getenv('ULTIDEM_CLIENT_SECRET') ?: '');
        if ($resp['status'] !== 200 || $resp['body'] === null) {
            throw new SignInUnavailable('client_binding_unavailable', 'client binding fetch failed: HTTP ' . $resp['status']);
        }
        [$client, $expiresAt] = clientFromBinding($resp['body']['binding'] ?? null, $issuer, $clientId);
    } catch (SignInUnavailable $e) {
        if ($cached !== null && $cached['expiresAt'] - 60 > $now) {
            return $cached['client'];
        }
        throw $e;
    }
    // Write-then-rename so a concurrent request never reads half a file.
    $tmp = $cacheFile . '.' . bin2hex(random_bytes(4));
    if (@file_put_contents($tmp, json_encode(['client' => $client, 'expiresAt' => $expiresAt], JSON_UNESCAPED_SLASHES)) !== false) {
        @chmod($tmp, 0600);
        @rename($tmp, $cacheFile);
    }
    return $client;
}

/**
 * The `credentials` of a request, from fact names: POST /entries to the
 * sidecar, which resolves each name against the published definitions (each
 * rehashed to its ID). Throws SignInUnavailable when the sidecar cannot
 * answer or does not know a fact.
 */
function requestEntries(array $facts): array
{
    $resp = httpPostJson(verifierUrl() . '/entries', json_encode(['entries' => $facts], JSON_THROW_ON_ERROR));
    $data = $resp['body'];
    if ($resp['status'] !== 200 || $data === null) {
        throw new SignInUnavailable('fact_definitions_unavailable', 'verifier sidecar unreachable');
    }
    if (($data['ok'] ?? false) !== true || !is_array($data['credentials'] ?? null)) {
        throw new SignInUnavailable(
            'fact_definitions_unavailable',
            trim((string) ($data['reason'] ?? '') . ' ' . (string) ($data['fact'] ?? '')),
        );
    }
    return array_values($data['credentials']);
}

// Bound the demo across all PHP sessions. Production uses a shared store with rate limits.
function pendingRequest(string $nonce, ?array $mint = null): ?array
{
    $key = hash('sha256', issuer() . "\0" . appOrigin() . "\0" . getenv('ULTIDEM_CLIENT_SECRET'));
    $path = sys_get_temp_dir() . "/ultidem-requests-$key";
    $file = fopen($path, 'c+');
    if (!$file || !flock($file, LOCK_EX)) {
        throw new RuntimeException('Presentation store unavailable');
    }
    try {
        chmod($path, 0600);
        $entries = json_decode(stream_get_contents($file), true) ?: [];
        $now = time();
        $entries = array_filter($entries, fn($entry) => $entry['exp'] > $now);
        $stored = $entries[$nonce]['request'] ?? null;
        unset($entries[$nonce]);
        if ($mint !== null) {
            // The global store holds 128 requests and evicts the oldest.
            // In production, add a rate limit per client.
            if (count($entries) >= 128) array_shift($entries);
            $entries[$nonce] = ['request' => $mint, 'exp' => $now + 300];
        }
        $data = json_encode($entries, JSON_THROW_ON_ERROR);
        if (!rewind($file) || !ftruncate($file, 0) || fwrite($file, $data) !== strlen($data)) {
            throw new RuntimeException('Presentation store unavailable');
        }
        return $stored;
    } finally {
        fclose($file);
    }
}

/**
 * Build and remember a v2 request for this origin asking for $facts
 * (SIGN_IN_FACTS shape; [] for identity only). Throws SignInUnavailable when
 * the client binding or the fact definitions cannot be had — answer 503,
 * never a request the extension refuses.
 */
function mintPresentationRequest(array $facts = SIGN_IN_FACTS, string $slot = 'presentation_nonce'): array
{
    $client = clientBinding();
    $credentials = $facts === [] ? [] : requestEntries($facts);
    $nonce = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    // Every array here is a JSON list or a string-keyed object, so
    // json_encode renders [] for an empty list, never {}.
    $request = [
        'v' => PRESENTATION_VERSION,
        'origin' => appOrigin(),
        'client' => $client,
        'nonce' => $nonce,
        'credentials' => $credentials,
    ];
    pendingRequest($nonce, $request);
    $_SESSION[$slot] = $nonce;
    return $request;
}

function takePresentationRequest(?string $nonce, string $slot = 'presentation_nonce'): ?array
{
    if ($nonce === null || $nonce !== ($_SESSION[$slot] ?? null)) {
        return null;
    }
    unset($_SESSION[$slot]);
    return pendingRequest($nonce);
}

/**
 * Verify one presentation against the request THIS server minted for it.
 *
 * POSTs {request, presentation, origin} to the verifier sidecar, which runs
 * @ultidem/sdk's verifySignInPresentation. Returns
 * ['ok' => true, 'sub', 'assurance', 'email', 'credentials', 'omitted'] or
 * ['ok' => false, 'reason'] with the SDK's stable reason code (log it; show
 * the user one generic failure). Any transport failure is
 * VERIFIER_UNAVAILABLE — fail closed, never accept a sign-in the verifier did
 * not confirm.
 *
 * Each credential carries its definition's `name` and `label` and its
 * disclosed values keyed by value name (`email`, `over_18`); `email` is the
 * `email` fact's value, or null.
 *
 * `omitted` lists requested entries (each as its accept-set of fact IDs) with
 * NO proof in the presentation: the user declined them or does not hold them,
 * indistinguishable by design. Not a failure — but anything that depended on
 * a requested credential MUST check this list (or `credentials`) before
 * granting it.
 *
 * $presentation is the decoded JSON value the page relayed (stdClass, so that
 * empty objects survive re-encoding).
 */
function verifyPresentation(array $request, mixed $presentation): array
{
    $body = json_encode([
        'request' => $request,
        'presentation' => $presentation,
        'origin' => appOrigin(),
    ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    $resp = httpPostJson(verifierUrl() . '/verify', $body);
    if ($resp['status'] !== 200 || $resp['body'] === null) {
        return ['ok' => false, 'reason' => 'VERIFIER_UNAVAILABLE'];
    }
    $data = $resp['body'];
    if (($data['ok'] ?? false) !== true || !is_string($data['sub'] ?? null)) {
        return ['ok' => false, 'reason' => (string) ($data['reason'] ?? 'INVALID_PROOF')];
    }
    return [
        'ok' => true,
        'sub' => $data['sub'],
        'assurance' => $data['assurance'] ?? null,
        'email' => is_string($data['email'] ?? null) ? $data['email'] : null,
        'credentials' => is_array($data['credentials'] ?? null) ? $data['credentials'] : [],
        'omitted' => is_array($data['omitted'] ?? null) ? $data['omitted'] : [],
    ];
}

// The `name` claim is optional — compose it from given/family when absent.
function displayName(array $claims): string
{
    if (!empty($claims['name'])) {
        return $claims['name'];
    }
    $composed = trim(($claims['given_name'] ?? '') . ' ' . ($claims['family_name'] ?? ''));
    return $composed !== '' ? $composed : '(no name shared)';
}

function page(string $body): void
{
    echo '<!doctype html><meta charset="utf-8"><title>One PHP example</title>'
        . '<link rel="stylesheet" href="/one-signin.css">'
        . '<body style="font-family: system-ui; max-width: 40rem; margin: 4rem auto;">'
        . $body
        . '</body>';
}

function logUltidemSignIn(array $idClaims, array $userinfo): void
{
    if (getenv('DEBUG_CLAIMS') !== '1') {
        error_log('sub: ' . $idClaims['sub']);
        return;
    }
    $shown = fn($v) => $v ?? '(not shared)';
    $lines = [
        '================ Sign in with One ================',
        'sub          : ' . ($idClaims['sub'] ?? ''),
        'name         : ' . displayName($userinfo),
        'given_name   : ' . $shown($userinfo['given_name'] ?? null),
        'family_name  : ' . $shown($userinfo['family_name'] ?? null),
        // An email claim is only ever released from a valid email-credential
        // proof, so its presence is the verification; there is no
        // email_verified flag.
        'email        : ' . $shown($userinfo['email'] ?? null),
        '--- full ID token claims ---',
        json_encode($idClaims, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES),
        '--- userinfo response ---',
        json_encode($userinfo, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES),
        '=================================================',
    ];
    // error_log goes to stderr — visible in `php -S` and docker logs.
    error_log(implode("\n", $lines));
}

// A PHP app has no long-lived startup, so this is the closest equivalent: an
// APP_BASE_URL Ultidem will mint no pseudonym for is a misconfiguration, and
// it should stop the very first request rather than the first sign-in. Answer
// 500 explicitly: an uncaught exception under display_errors goes out as 200,
// which a health check or load balancer would read as a working site.
try {
    appOrigin();
} catch (RuntimeException $e) {
    error_log($e->getMessage());
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Misconfigured APP_BASE_URL' . "\n";
    exit(1);
}
