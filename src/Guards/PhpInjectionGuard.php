<?php

namespace Shieldwall\Firewall\Guards;

class PhpInjectionGuard extends PatternGuard
{
    public function key(): string
    {
        return 'php';
    }

    public function label(): string
    {
        return 'PHP code injection';
    }

    protected function patterns(): array
    {
        return [
            '/<\?(?:php\b|=)/i' => 'PHP open tag',
            '/\b(?:shell_exec|passthru|proc_open|popen|pcntl_exec|base64_decode|gzinflate|gzuncompress|str_rot13|create_function|call_user_func(?:_array)?|file_put_contents|move_uploaded_file|phpinfo)\s*\(/i' => 'Dangerous PHP function',
            '/\b(?:eval|assert|system|exec|include|require|include_once|require_once)\s*\(\s*[\'"`$]/i' => 'PHP code execution',
            '/\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES|ENV|SESSION)\s*\[/' => 'Superglobal access',
            '/(?:^|[;{])\s*[OC]:\d+:"[\w\\\\]+":\d+:\{/' => 'PHP object injection',
        ];
    }
}
