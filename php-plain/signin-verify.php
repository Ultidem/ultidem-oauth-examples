<?php
// POST /signin/verify (routed here by router.php) — direct sign-in, step 3.
//
// Body: { nonce, presentation }. Takes the stored request (consuming the
// nonce) and hands {request, presentation, origin} to the verifier sidecar,
// which runs @ultidem/sdk's verifySignInPresentation. What comes back is this
// app's pseudonym `sub` and the disclosed values (credentials named by fact,
// values by value name) — a shared email can link accounts.
//
// Require JSON and consume only requests from this browser session.

declare(strict_types=1);

require __DIR__ . '/lib.php';

header('Content-Type: application/json');

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'method_not_allowed']);
    exit;
}

$rejected = fn(string $reason) => print(json_encode(['verified' => false, 'reason' => $reason]));

// The wire contract's 64 KB presentation ceiling plus envelope slack, enforced
// on the bytes actually READ: an oversized body stops the read rather than
// being buffered and measured afterwards, and never reaches any cryptography.
$raw = readLimitedBody();
if ($raw === null) {
    $rejected('PRESENTATION_TOO_LARGE');
    exit;
}
// Decoded to stdClass (not arrays) so empty JSON objects survive re-encoding
// on the way to the verifier.
$body = json_decode($raw);
if (!is_object($body)) {
    http_response_code(400);
    $rejected('MALFORMED_PRESENTATION');
    exit;
}

session_start();

// Consume first: whatever happens next, this nonce is spent.
$request = takePresentationRequest(is_string($body->nonce ?? null) ? $body->nonce : null);
if ($request === null) {
    $rejected('NONCE_UNKNOWN_OR_REPLAYED');
    exit;
}

$result = verifyPresentation($request, $body->presentation ?? null);
if ($result['ok'] !== true) {
    // Stable SDK reason codes — fine to log; keep the user-facing message generic.
    error_log('direct sign-in rejected: ' . $result['reason']);
    $rejected($result['reason']);
    exit;
}

// `omitted` lists requested entries the user declined or does not hold —
// indistinguishable by design. Sign-in never depends on them, but anything
// that DOES (an email-gated feature, an age gate) must check this list (or
// `credentials`) before proceeding. `ok` alone is not "everything was proven".

error_log('======= Sign in with One, direct (presentation) =======');
error_log('sub          : ' . $result['sub']);
if (getenv('DEBUG_CLAIMS') === '1') error_log(json_encode($result['credentials']));
if (!session_regenerate_id(true)) throw new RuntimeException('Session unavailable');

// This IS a sign-in: an app would mint its session here, keyed on `sub`.
echo json_encode([
    'verified' => true,
    'sub' => $result['sub'],
    'email' => $result['email'],
    'credentials' => $result['credentials'],
    'omitted' => $result['omitted'],
], JSON_UNESCAPED_SLASHES);
