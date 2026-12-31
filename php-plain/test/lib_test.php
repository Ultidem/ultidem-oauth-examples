<?php
// Tests for the hand-ported rules in lib.php: the canonical-origin rule
// (https, or http only for loopback and .onion), the presentation-body
// ceiling (enforced on the bytes actually READ) and the client-binding check.
// The full request/verify round-trip runs against the sidecar in
// ../verifier-sidecar/e2e.mjs. Run: `php test/lib_test.php`.

declare(strict_types=1);

require __DIR__ . '/../lib.php';
require_once __DIR__ . '/../signin-errors.php';

$failures = 0;

$upstream = new GuzzleHttp\Exception\ServerException(
    '503: private@example.com',
    new GuzzleHttp\Psr7\Request('GET', 'https://example.com/userinfo', ['Authorization' => 'Bearer secret']),
    new GuzzleHttp\Psr7\Response(503, [], '{"email":"private@example.com"}')
);
ob_start();
handleSignIn(function () use ($upstream): void {
    throw $upstream;
});
$failure = ob_get_clean();
same('upstream exception status', 502, http_response_code());
same('upstream exception body', 'Sign-in failed', $failure);

function ok(string $what, bool $condition): void
{
    global $failures;
    if ($condition) {
        echo "ok   $what\n";
        return;
    }
    $failures++;
    echo "FAIL $what\n";
}

function shortly($value): string
{
    if (is_string($value) && strlen($value) > 40) {
        return 'string(' . strlen($value) . ')';
    }
    return var_export($value, true);
}

function same(string $what, $expected, $actual): void
{
    ok($what . ' -> ' . shortly($actual), $expected === $actual);
}

function rejects(string $baseUrl): void
{
    try {
        $origin = canonicalOrigin($baseUrl);
        ok("rejects $baseUrl — but returned $origin", false);
    } catch (RuntimeException $e) {
        ok("rejects $baseUrl", true);
    }
}

// --- canonicalOrigin ---------------------------------------------------------

same('https origin lowercased, no path', 'https://app.example.com', canonicalOrigin('https://App.Example.com/x'));
same('default https port dropped', 'https://app.example.com', canonicalOrigin('https://app.example.com:443/'));
same('non-default port kept', 'https://app.example.com:8443', canonicalOrigin('https://app.example.com:8443'));
same('http loopback allowed', 'http://localhost:4011', canonicalOrigin('http://localhost:4011'));
same('http 127.0.0.1 allowed', 'http://127.0.0.1:4011', canonicalOrigin('http://127.0.0.1:4011'));
same('http [::1] allowed', 'http://[::1]:4011', canonicalOrigin('http://[::1]:4011'));
same('default http port dropped', 'http://localhost', canonicalOrigin('http://localhost:80'));
same('http .onion allowed', 'http://abcdefghij234567.onion', canonicalOrigin('http://abcdefghij234567.onion'));

// Plain http anywhere else earns no Ultidem pseudonym, so it must fail here.
rejects('http://app.example.com');
rejects('http://app.example.com:4011');
rejects('http://192.168.1.10:4011');
rejects('http://onion');            // ".onion" is a suffix rule, not a substring one
rejects('http://evil.example/.onion');
rejects('ftp://app.example.com');
rejects('https://user:pw@app.example.com');
rejects('not a url');
rejects('');

// --- readLimitedStream -------------------------------------------------------
//
// The ceiling is enforced on the bytes actually READ: CONTENT_LENGTH is
// attacker-authored and a chunked body has none, so neither bounds what the
// process buffers.

function streamOf(string $payload)
{
    $stream = fopen('php://memory', 'r+b');
    fwrite($stream, $payload);
    rewind($stream);
    return $stream;
}

same('body under the limit', '{"nonce":"abc"}', readLimitedStream(streamOf('{"nonce":"abc"}'), 1024));
same('empty body', '', readLimitedStream(streamOf(''), 1024));
same('body of exactly the limit', str_repeat('x', 1024), readLimitedStream(streamOf(str_repeat('x', 1024)), 1024));
same('one byte over the limit', null, readLimitedStream(streamOf(str_repeat('x', 1025)), 1024));
same('far over the limit', null, readLimitedStream(streamOf(str_repeat('x', 500000)), 1024));
same('default limit is the wire-contract ceiling', 80 * 1024, PRESENTATION_BODY_LIMIT);
same('default limit applied', null, readLimitedStream(streamOf(str_repeat('x', PRESENTATION_BODY_LIMIT + 1))));

// --- clientFromBinding -------------------------------------------------------
//
// The binding's signature is the extension's and the verifier's to check; the
// RP decodes it only to cache it until `exp` and to catch a wrong issuer.

function b64url(string $raw): string
{
    return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
}

function bindingFor(array $payload): string
{
    return b64url('{"alg":"ML-DSA-87","typ":"ultidem-client-binding+jwt"}') . '.' . b64url(json_encode($payload)) . '.' . b64url('sig');
}

function throwsUnavailable(string $what, callable $fn): void
{
    try {
        $fn();
        ok("$what — but it was accepted", false);
    } catch (SignInUnavailable $e) {
        ok("$what ({$e->getMessage()})", $e->getMessage() === 'client_binding_unavailable');
    }
}

$idp = 'https://oauth.ultidem.com';
$good = bindingFor(['iss' => $idp, 'sub' => 'cli_1', 'origins' => ['http://localhost:4011'], 'iat' => 1, 'exp' => 2000000000]);
[$client, $exp] = clientFromBinding($good, $idp, 'cli_1');
same('binding: client member', ['issuer' => $idp, 'id' => 'cli_1', 'binding' => $good], $client);
same('binding: expiry read from the payload', 2000000000, $exp);
throwsUnavailable('binding for another client refused', fn() => clientFromBinding($good, $idp, 'cli_2'));
throwsUnavailable('binding from another issuer refused', fn() => clientFromBinding($good, 'https://idp.example', 'cli_1'));
throwsUnavailable('not a JWS refused', fn() => clientFromBinding('nope', $idp, 'cli_1'));
throwsUnavailable('missing binding refused', fn() => clientFromBinding(null, $idp, 'cli_1'));

// The v2 request encodes empty lists as [] (never {}): the verifier hashes the
// canonical JSON of the RP's copy, and {} is a different request.
same('empty credentials encode as a list', '{"v":2,"credentials":[]}', json_encode(['v' => PRESENTATION_VERSION, 'credentials' => []]));
same('sign-in asks for the email fact by name', 'email', SIGN_IN_FACTS[0]['fact']);

// The ID token: only a token the sidecar confirmed is accepted.
same('token: confirmed', ['ok' => true, 'claims' => ['sub' => 'nym_x']],
    tokenVerdict(['status' => 200, 'body' => ['ok' => true, 'claims' => ['sub' => 'nym_x']], 'raw' => '']));
same('token: ES256 refused by the sidecar', ['ok' => false, 'reason' => 'TOKEN_ALG_UNSUPPORTED'],
    tokenVerdict(['status' => 200, 'body' => ['ok' => false, 'reason' => 'TOKEN_ALG_UNSUPPORTED'], 'raw' => '']));
same('token: no sidecar fails closed', ['ok' => false, 'reason' => 'VERIFIER_UNAVAILABLE'],
    tokenVerdict(['status' => 0, 'body' => null, 'raw' => false]));
same('token: ok without claims refused', false,
    tokenVerdict(['status' => 200, 'body' => ['ok' => true], 'raw' => ''])['ok']);

require_once __DIR__ . '/../age-check.php';
$_SESSION = [];
$group = fn($level, $answer = true) => [
    'verification' => ['assurance_level' => $level], 'claims' => ['age_over_18' => $answer],
];
$token = fn($groups, $low = false, $sub = 'one') => ageToken('one', [
    'sub' => $sub, 'verified_claims' => $groups, 'exp' => time() + 900,
], $low);
same('age: complete groups only', 'NOT_PROVEN', $token([$group('high', false), $group('low')])['reason']);
same('age: boolean only', null, $token($group('high', 1))['proof']);
same('age: same subject', 'SUBJECT_NOT_SIGNED_IN_USER', $token($group('high'), false, 'two')['reason']);
$proof = $token([$group('high'), $group('low')], true)['proof'];
same('age: strongest complete group', 'high', $proof['level']);
ok('age: ten minute ceiling', $proof['exp'] <= time() + 600);
same('age: no downgrade', $proof, $token($group('low'), true)['proof']);
same('age: missing proof preserves prior', $proof, $token(null)['proof']);
$_SESSION['age']['proof']['exp'] = time();
same('age: expired', null, ageResult()['proof']);

$request = ['credentials' => [['facts' => ['a']]]];
$nonce = oidcNonce();
pendingRequest($nonce, $request);
$_SESSION["age_nonce"] = $nonce;
same("age: sign-in cannot spend the nonce", null, takePresentationRequest($nonce));
same("age: take the stored request", $request, takePresentationRequest($nonce, "age_nonce"));
same("age: replay refused", null, takePresentationRequest($nonce, "age_nonce"));

$credential = ['fact' => 'b', 'name' => 'age', 'assuranceLevel' => 'low',
    'exp' => time() + 30, 'disclosed' => ['over_18' => 1]];
$direct = fn($proof, $low) => agePresentation('one', $request, $low,
    ['ok' => true, 'sub' => 'one', 'credentials' => [$proof]]);
same('age: wrong fact', null, $direct($credential, true)['proof']);
$credential['fact'] = 'a';
same('age: low disabled', null, $direct($credential, false)['proof']);
$credential['disclosed']['over_18'] = true;
same('age: numeric predicate only', null, $direct($credential, true)['proof']);
$credential['disclosed']['over_18'] = 1;
same('age: credential expiry', $credential['exp'], $direct($credential, true)['proof']['exp']);

echo $failures === 0 ? "\nall ok\n" : "\n$failures failure(s)\n";
exit($failures === 0 ? 0 : 1);
