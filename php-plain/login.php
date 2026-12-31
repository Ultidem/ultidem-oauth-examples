<?php
// The whole OAuth flow, two-phase on this one URL:
//   - no code or error yet -> build the authorization URL (league generates state +
//     PKCE verifier/challenge; we add a nonce), stash them in the session,
//     redirect out
//   - Ultidem redirects back with ?code -> validate state, exchange the code
//     (league sends the PKCE verifier + client secret), have the verifier
//     sidecar check the ML-DSA-87 ID token against the provider JWKS, fetch
//     userinfo, store the session

declare(strict_types=1);

require_once __DIR__ . '/signin-errors.php';

handleSignIn(function (): void {
    require __DIR__ . '/lib.php';

    if (is_string($_GET['state'] ?? null) && str_starts_with($_GET['state'], 'age.')) {
        $path = '/login.php';
        require __DIR__ . '/age.php';
        return;
    }

    session_start();

    $provider = ultidemProvider();

    if (!isset($_GET['code']) && !isset($_GET['error'])) {
        // The nonce binds the ID token to this authorization request.
        $nonce = oidcNonce();
        $authUrl = $provider->getAuthorizationUrl(['nonce' => $nonce]);
        $_SESSION['oauth2_state'] = $provider->getState();
        $_SESSION['pkce_verifier'] = $provider->getPkceCode();
        $_SESSION['oauth2_nonce'] = $nonce;
        header('Location: ' . $authUrl);
        exit;
    }

    if (($_GET['state'] ?? '') !== ($_SESSION['oauth2_state'] ?? null)) {
        http_response_code(400);
        exit('state mismatch — possible CSRF, aborting');
    }
    $verifier = $_SESSION['pkce_verifier'];
    $nonce = (string) ($_SESSION['oauth2_nonce'] ?? '');
    unset($_SESSION['oauth2_state'], $_SESSION['pkce_verifier'], $_SESSION['oauth2_nonce']);

    if (isset($_GET['error'])) {
        http_response_code(400);
        exit('Sign-in declined');
    }
    $provider->setPkceCode($verifier);
    $token = $provider->getAccessToken('authorization_code', ['code' => $_GET['code']]);

    // Verify the ML-DSA-87 ID token (through the verifier sidecar).
    $idToken = $token->getValues()['id_token'] ?? '';
    try {
        $idClaims = verifyIdToken($idToken, $nonce);
    } catch (RuntimeException $e) {
        http_response_code(400);
        exit('Invalid ID token');
    }

    // Userinfo endpoint with the access token.
    $discovery = discovery();
    $request = $provider->getAuthenticatedRequest('GET', $discovery['userinfo_endpoint'], $token);
    $response = $provider->getResponse($request);
    if ($response->getStatusCode() < 200 || $response->getStatusCode() >= 300) {
        http_response_code(502);
        exit('Invalid UserInfo');
    }
    $userinfo = json_decode((string) $response->getBody(), true);
    $sub = $userinfo['sub'] ?? null;
    if (!is_string($sub) || $sub === '' || $sub !== ($idClaims['sub'] ?? null)) {
        http_response_code(502);
        exit('Invalid UserInfo');
    }

    logUltidemSignIn($idClaims, $userinfo);

    if (!session_regenerate_id(true)) throw new RuntimeException('Session unavailable');
    unset($_SESSION['age'], $_SESSION['age_request'], $_SESSION['age_nonce'], $_SESSION['age_low']);
    $_SESSION['user'] = ['id_claims' => $idClaims, 'userinfo' => $userinfo];
    header('Location: /');
});
