<?php

namespace Shieldwall\Firewall\Guards;

class LfiGuard extends PatternGuard
{
    public function key(): string
    {
        return 'lfi';
    }

    public function label(): string
    {
        return 'Path traversal / file inclusion';
    }

    protected function patterns(): array
    {
        return [
            '/(?:\.\.[\/\\\\]){2,}/' => 'Directory traversal',
            '/(?:^|[\/\\\\.])etc\/(?:passwd|shadow|group|issue|hosts)\b/i' => 'System file access',
            '/\/proc\/self\/(?:environ|cmdline|fd|maps)/i' => 'Process file access',
            '/\b(?:win\.ini|boot\.ini|system32[\/\\\\]drivers)\b/i' => 'Windows system file access',
            '/\b(?:php|file|zip|phar|expect|glob|data|zlib|compress\.zlib|compress\.bzip2)\s*:\/\//i' => 'Stream wrapper',
            '/\x00/' => 'Null byte',
        ];
    }
}
