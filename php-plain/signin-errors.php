<?php
declare(strict_types=1);

// Guzzle and OAuth exceptions can include entire responses. Keep PHP warnings
// and traces off the wire too, even under the development server.
ini_set('display_errors', '0');

function handleSignIn(callable $handler): void
{
    try {
        $handler();
    } catch (Throwable $e) {
        error_log('Sign-in failed: ' . get_class($e));
        http_response_code(502);
        header('Content-Type: text/plain; charset=utf-8');
        echo 'Sign-in failed';
    }
}
