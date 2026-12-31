<?php
declare(strict_types=1);

require_once __DIR__ . '/lib.php';
require_once __DIR__ . '/age-check.php';

// Route the registered callback without sharing sign-in's pending state.
final class AgeProvider extends League\OAuth2\Client\Provider\GenericProvider
{
    protected function getRandomState($length = 32): string
    {
        return 'age.' . parent::getRandomState($length);
    }
}

function finishAge(string $sub): void
{
    $pending = $_SESSION['age_request'] ?? null;
    if (!$pending || $pending['state'] !== $_GET['state'] || $pending['expires'] <= time()) {
        ageResult('REQUEST_EXPIRED');
        return;
    }
    unset($_SESSION['age_request']);
    if (isset($_GET['error']) || !is_string($_GET['code'] ?? null)) {
        ageResult(($_GET['error'] ?? '') === 'access_denied' ? 'DECLINED' : 'REQUEST_EXPIRED');
        return;
    }
    try {
        $provider = ultidemProvider();
        $provider->setPkceCode($pending['verifier']);
        $token = $provider->getAccessToken('authorization_code', ['code' => $_GET['code']]);
        $claims = verifyIdToken($token->getValues()['id_token'] ?? '', $pending['nonce']);
        ageToken($sub, $claims, $pending['low']);
    } catch (Throwable) {
        ageResult('REQUEST_EXPIRED');
    }
}

// PHP's file session holds the visitor's exclusive lock through the final write.
session_start();
header('Cache-Control: no-store');
$sub = $_SESSION['user']['id_claims']['sub'] ?? null;
if (!is_string($sub) || $sub === '') {
    http_response_code(401);
    return;
}
$post = in_array($path, ['/age/request', '/age/verify'], true);
if ($_SERVER['REQUEST_METHOD'] !== ($post ? 'POST' : 'GET')) {
    http_response_code(405);
    return;
}
if ($path === '/login.php') {
    finishAge($sub);
    header('Location: /');
    return;
}
if ($path === '/age') {
    $low = ($_GET['allowLowAge'] ?? '') === '1';
    $verification = ['trust_framework' => null];
    if ($low) {
        $verification['assurance_level'] = ['values' => AGE_LEVELS];
    }
    $group = ['verification' => $verification, 'claims' => ['age_over_18' => null]];
    $provider = ultidemProvider(AgeProvider::class);
    $nonce = oidcNonce();
    $url = $provider->getAuthorizationUrl([
        'scope' => 'openid', 'prompt' => 'consent', 'nonce' => $nonce,
        'claims' => json_encode(['id_token' => ['verified_claims' => $group]], JSON_THROW_ON_ERROR),
    ]);
    $_SESSION['age_request'] = [
        'low' => $low, 'nonce' => $nonce, 'state' => $provider->getState(),
        'verifier' => $provider->getPkceCode(), 'expires' => time() + 300,
    ];
    header('Location: ' . $url);
    return;
}

header('Content-Type: application/json');
if ($path === '/age/result') {
    echo json_encode(ageResult());
    return;
}
if ($type !== 'application/json' || !is_object($body = json_decode(readLimitedBody() ?? ''))) {
    http_response_code(400);
    return;
}
try {
    if ($path === '/age/request') {
        $low = ($body->allowLowAge ?? false) === true;
        $facts = [['fact' => 'age', 'disclose' => ['over_18'], 'allowLowAge' => $low]];
        $request = mintPresentationRequest($facts, 'age_nonce');
        $_SESSION['age_low'] = $low;
        echo json_encode(['request' => $request]);
        return;
    }
    $request = takePresentationRequest(is_string($body->nonce ?? null) ? $body->nonce : null, 'age_nonce');
    if (!$request) {
        echo json_encode(['reason' => 'NONCE_UNKNOWN_OR_REPLAYED']);
        return;
    }
    $low = $_SESSION['age_low'];
    unset($_SESSION['age_low']);
    $result = verifyPresentation($request, $body->presentation ?? null);
    echo json_encode(agePresentation($sub, $request, $low, $result));
} catch (RuntimeException $error) {
    if ($error instanceof SignInUnavailable && str_starts_with($error->detail, 'UNKNOWN_FACT')) {
        echo json_encode(['reason' => 'no_checks_available']);
        return;
    }
    http_response_code(503);
    echo json_encode(['reason' => 'SERVICE_UNAVAILABLE']);
}
