<?php

namespace Shieldwall\Firewall\Guards;

use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Shieldwall\Firewall\Support\Settings;
use Shieldwall\Firewall\Support\Violation;

class UrlGuard implements Guard
{
    public function key(): string
    {
        return 'url';
    }

    public function label(): string
    {
        return 'Blocked URLs / probes';
    }

    public function check(Request $request, Settings $settings): ?Violation
    {
        $path = strtolower(rawurldecode($request->getPathInfo()));

        foreach ((array) $settings->get('guards.url.patterns', []) as $pattern) {
            $pattern = strtolower(trim((string) $pattern));

            if ($pattern === '') {
                continue;
            }

            // Wildcard patterns match the whole path ("*.sql", "/admin/*"),
            // plain patterns match anywhere in it ("wp-login.php").
            $hit = str_contains($pattern, '*')
                ? Str::is('/'.ltrim($pattern, '/'), $path) || Str::is($pattern, $path)
                : str_contains($path, $pattern);

            if ($hit) {
                return new Violation('url', "Blocked URL pattern ({$pattern})", '(path)', Str::limit($path, 500));
            }
        }

        return null;
    }
}
