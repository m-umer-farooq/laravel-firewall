<?php

namespace Shieldwall\Firewall\Guards;

use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Shieldwall\Firewall\Support\Settings;
use Shieldwall\Firewall\Support\Violation;

/**
 * Defence in depth on top of Laravel's CSRF token: rejects state-changing
 * requests that a browser marks as coming from another site.
 */
class CsrfGuard implements Guard
{
    protected const SAFE_METHODS = ['GET', 'HEAD', 'OPTIONS', 'TRACE'];

    public function key(): string
    {
        return 'csrf';
    }

    public function label(): string
    {
        return 'CSRF (cross-site requests)';
    }

    public function check(Request $request, Settings $settings): ?Violation
    {
        if (in_array($request->getMethod(), self::SAFE_METHODS, true)) {
            return null;
        }

        $except = array_map(fn ($p) => ltrim((string) $p, '/'), (array) $settings->get('guards.csrf.except', []));

        if ($except !== [] && $request->is(...$except)) {
            return null;
        }

        $origin = (string) $request->headers->get('Origin', '');

        if ($origin !== '' && $origin !== 'null') {
            if ($this->isAllowedOrigin($origin, $request, $settings)) {
                return null;
            }

            return new Violation('csrf', 'Cross-site '.$request->getMethod().' request from another origin', 'Origin', Str::limit($origin, 255));
        }

        // No Origin header: fall back to Fetch Metadata, sent by all modern browsers.
        if (strtolower((string) $request->headers->get('Sec-Fetch-Site')) === 'cross-site') {
            return new Violation('csrf', 'Cross-site '.$request->getMethod().' request (Sec-Fetch-Site)', 'Sec-Fetch-Site', 'cross-site');
        }

        return null;
    }

    protected function isAllowedOrigin(string $origin, Request $request, Settings $settings): bool
    {
        $host = strtolower((string) parse_url($origin, PHP_URL_HOST));
        $port = parse_url($origin, PHP_URL_PORT);
        $hostWithPort = $port ? "{$host}:{$port}" : $host;

        if ($host === '') {
            return false;
        }

        if ($host === strtolower($request->getHost()) || $hostWithPort === strtolower($request->getHttpHost())) {
            return true;
        }

        $appHost = strtolower((string) parse_url((string) config('app.url'), PHP_URL_HOST));
        if ($appHost !== '' && $host === $appHost) {
            return true;
        }

        foreach ((array) $settings->get('guards.csrf.allowed_origins', []) as $allowed) {
            $allowed = strtolower(trim((string) $allowed));
            $allowedHost = (string) (parse_url($allowed, PHP_URL_HOST) ?: $allowed);

            if ($allowedHost !== '' && (Str::is($allowedHost, $host) || Str::is($allowedHost, $hostWithPort))) {
                return true;
            }
        }

        return false;
    }
}
