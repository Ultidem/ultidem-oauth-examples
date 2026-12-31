<?php
// Home / profile page. The sign-in flow itself lives in login.php.

declare(strict_types=1);

require __DIR__ . '/lib.php';

session_start();

if ($path === '/logout') {
    // Ultidem is sessionless — logout is purely local to this app.
    session_destroy();
    header('Location: /');
    exit;
}

$user = $_SESSION['user'] ?? null;

if ($user === null) {
    page(
        '<h1>One + PHP</h1>'
        . '<p data-one-signin issuer="' . htmlspecialchars(issuerOrigin(), ENT_QUOTES) . '"><a class="one-signin" href="/login.php"><span class="one-signin__mark" aria-hidden="true"></span>Sign in with One</a> (standard OIDC redirect)</p>'
        . '<hr>'
        . '<h2>Or: sign in directly with the browser extension</h2>'
        . '<p>No redirect. This server mints a presentation request with a '
        . 'single-use nonce; the One extension answers with zero-knowledge '
        . 'proofs over the credentials it holds, bound to this origin and that '
        . 'request; the verifier sidecar checks them offline. The <code>sub</code> '
        . 'is the user&#39;s pseudonym for this app — the same one the OAuth '
        . 'flow yields, and other apps receive different pseudonyms.</p>'
        . '<button id="ext-signin">Sign in with the One extension</button>'
        . '<p id="ext-status" role="status" aria-live="polite"></p>'
        . '<div id="ext-result" aria-live="polite"></div>'
        . '<script src="/extension-signin.js"></script>'
        . '<script src="/one-signin-inline.js" defer></script>'
    );
    exit;
}

$userinfo = $user['userinfo'];
$email = $userinfo['email'] ?? '';
$sub = htmlspecialchars((string) ($user['id_claims']['sub'] ?? ''));
// An email claim is only ever released from a valid email-credential proof, so its
// presence IS the verification; there is no email_verified flag. See
// ../ACCOUNT-VERIFICATION.md.
$emailBadge = '<span style="color:green">(verified by credential)</span>';
page(
    '<h1>Signed in</h1>'
    . '<p><strong>' . htmlspecialchars(displayName($userinfo)) . '</strong> '
    . ($email !== '' ? '&lt;' . htmlspecialchars($email) . '&gt; ' . $emailBadge : '') . '</p>'
    . '<h2>ID token claims</h2>'
    . '<pre>' . htmlspecialchars(json_encode($user['id_claims'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)) . '</pre>'
    . '<h2>Userinfo</h2>'
    . '<pre>' . htmlspecialchars(json_encode($userinfo, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)) . '</pre>'
    . '<hr>'
    . '<h2>Same subject, no redirect</h2>'
    . '<p>Your OAuth <code>sub</code> is <code>' . $sub . '</code>. Sign in again '
    . 'with the browser extension directly — a fresh presentation, verified '
    . 'offline, bound to this request — and watch '
    . 'the same <code>sub</code> come back. A match is also a live possession '
    . 'proof: the holder of this pseudonym is present right now (the step-up / '
    . 'recovery primitive).</p>'
    . '<button id="ext-signin" data-oauth-sub="' . $sub . '">Prove it&#39;s the same subject</button>'
    . '<p id="ext-status" role="status" aria-live="polite"></p>'
    . '<div id="ext-result" aria-live="polite"></div>'
    . '<script src="/extension-signin.js"></script>'
    . '<hr>'
    . '<one-age></one-age><script src="/age.js" defer></script>'
    . '<form method="post" action="/logout"><button>Log out</button></form>'
);
