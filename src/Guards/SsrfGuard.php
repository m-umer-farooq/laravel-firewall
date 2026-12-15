<?php

namespace Shieldwall\Firewall\Guards;

/**
 * Server-side request forgery: user input that points the app at internal
 * hosts, cloud metadata endpoints or dangerous URL schemes. Only values that
 * are URLs are considered, so ordinary text never matches.
 */
class SsrfGuard extends PatternGuard
{
    public function key(): string
    {
        return 'ssrf';
    }

    public function label(): string
    {
        return 'Server-side request forgery (SSRF)';
    }

    protected function patterns(): array
    {
        $host = '(?:[a-z][a-z0-9+.-]*:)?\/\/(?:[^\/\s@]*@)?\[?';

        return [
            '/\b(?:gopher|dict|ldaps?|tftp|jar|netdoc|sftp)\s*:\/\//i' => 'Dangerous URL scheme',
            "/{$host}169\.254\.169\.254\b/i" => 'Cloud metadata endpoint',
            "/{$host}(?:metadata\.google\.internal|metadata\.azure\.com|100\.100\.100\.200|fd00:ec2::254)\b/i" => 'Cloud metadata endpoint',
            "/{$host}(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|0|::1?|::ffff:127(?:\.\d{1,3}){3})\]?(?::\d+)?(?:[\/?#]|$)/i" => 'Loopback address',
            "/{$host}(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|169\.254(?:\.\d{1,3}){2})(?::\d+)?(?:[\/?#]|$)/i" => 'Private network address',
            "/{$host}(?:0x[0-9a-f]{8}|0x7f[0-9a-f.x]*|2130706433|017700000001|0177(?:\.0+){2}\.0*1)(?::\d+)?(?:[\/?#]|$)/i" => 'Obfuscated loopback address',
            "/{$host}[^\/\s]*\.(?:nip\.io|xip\.io|sslip\.io|localtest\.me|lvh\.me)\b/i" => 'DNS rebinding / loopback domain',
        ];
    }
}
