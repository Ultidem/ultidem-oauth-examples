<?php
// POST /signin/request (routed here by router.php) — direct sign-in, step 1.
//
// Mints a v2 presentation request: this site's canonical
// origin, this app's client binding (fetched from the IdP with the client
// credentials, cached), a fresh single-use nonce, and the request entries for
// the facts to ask for (from the sidecar's POST /entries) — and remembers it.
// 503 when the binding or the fact definitions are unavailable.
// Server-side: a page-built request would prove nothing, since the point is
// that THIS server knows it asked for this sign-in.
//
// No login required — this endpoint is part of what *establishes* one, so a
// logged-out visitor is exactly who is expected to call it.

declare(strict_types=1);

require __DIR__ . '/lib.php';

header('Content-Type: application/json');

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'method_not_allowed']);
    exit;
}

if (!is_object(json_decode(readLimitedBody() ?? ''))) {
    http_response_code(400);
    exit;
}
session_start();

try {
    $request = mintPresentationRequest(SIGN_IN_FACTS);
} catch (SignInUnavailable $e) {
    error_log('presentation request not minted: ' . $e->getMessage() . ($e->detail !== '' ? ': ' . $e->detail : ''));
    http_response_code(503);
    echo json_encode(['error' => $e->getMessage()]);
    exit;
}

echo json_encode(['request' => $request], JSON_UNESCAPED_SLASHES);
