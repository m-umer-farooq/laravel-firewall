<?php

namespace Shieldwall\Firewall\Support;

final class Labels
{
    public const TYPES = [
        'sqli' => 'SQL injection',
        'xss' => 'XSS',
        'lfi' => 'Path traversal',
        'rce' => 'Command exec',
        'php' => 'PHP injection',
        'bots' => 'Bad bot',
        'url' => 'Blocked URL',
        'country' => 'Country',
        'rate_limit' => 'Rate limit',
        'login' => 'Brute force',
        'csrf' => 'CSRF',
        'scan' => 'Scanner',
        'blacklist' => 'Blacklisted',
        'nosql' => 'NoSQL injection',
        'ssrf' => 'SSRF',
        'ssti' => 'Template injection',
        'xxe' => 'XXE',
        'honeypot' => 'Honeypot',
        'threat_intel' => 'Threat feed',
        'account_lockout' => 'Account lockout',
        'challenge' => 'Challenge',
    ];

    public static function type(string $type): string
    {
        return self::TYPES[$type] ?? ucfirst(str_replace('_', ' ', $type));
    }

    /**
     * Colour family used for a log type badge.
     */
    public static function tone(string $type): string
    {
        return match ($type) {
            'sqli', 'rce', 'php', 'nosql', 'ssti', 'xxe' => 'danger',
            'xss', 'lfi', 'ssrf' => 'warn',
            'login', 'blacklist', 'scan', 'honeypot', 'account_lockout' => 'violet',
            'threat_intel', 'challenge' => 'info',
            'csrf' => 'warn',
            'rate_limit' => 'info',
            default => 'neutral',
        };
    }
}
