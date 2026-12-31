<?php
// Exact allow-list. Never delegate arbitrary URIs to the development server.
declare(strict_types=1);

$path = explode('?', $_SERVER['REQUEST_URI'], 2)[0];
$assets = [
    '/age.js' => 'application/javascript',
    '/extension-signin.js' => 'application/javascript',
    '/one-signin-inline.js' => 'application/javascript',
    '/one-signin.css' => 'text/css',
];
if (isset($assets[$path])) {
    header('Content-Type: ' . $assets[$path]);
    readfile(__DIR__ . $path);
    return true;
}
$routes = [
    '/age' => 'age.php',
    '/age/request' => 'age.php',
    '/age/verify' => 'age.php',
    '/age/result' => 'age.php',
    '/' => 'index.php',
    '/logout' => 'index.php',
    '/login.php' => 'login.php',
    '/signin/request' => 'signin-request.php',
    '/signin/verify' => 'signin-verify.php',
];
if (!isset($routes[$path])) {
    http_response_code(404);
    return true;
}

ini_set('session.use_strict_mode', '1');
session_set_cookie_params([
    'httponly' => true, 'samesite' => 'Lax',
    'secure' => parse_url((string)getenv('APP_BASE_URL'), PHP_URL_SCHEME) === 'https',
]);
$type = strtolower(trim(explode(';', $_SERVER['CONTENT_TYPE'] ?? '')[0]));
if (str_starts_with($path, '/signin/') && $type !== 'application/json') {
    http_response_code(400);
    return true;
}
if ($path === '/logout' && ($_SERVER['REQUEST_METHOD'] !== 'POST' || $type === 'application/json')) {
    http_response_code(405);
    return true;
}
require_once __DIR__ . '/signin-errors.php';
handleSignIn(function () use ($routes, $path, $type): void {
    require __DIR__ . '/' . $routes[$path];
});
return true;
