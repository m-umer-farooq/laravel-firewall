<?php

namespace Shieldwall\Firewall\Guards;

class SqlInjectionGuard extends PatternGuard
{
    public function key(): string
    {
        return 'sqli';
    }

    public function label(): string
    {
        return 'SQL injection';
    }

    protected function normalize(string $value): string
    {
        // Inline comments are a classic filter bypass: UNION/**/SELECT.
        return preg_replace('#/\*.*?\*/#s', ' ', parent::normalize($value)) ?? $value;
    }

    protected function patterns(): array
    {
        return [
            '/\bunion(?:\s+(?:all|distinct))?\s*\(?\s*select\b/i' => 'UNION SELECT statement',
            '/\bselect\b.{1,200}?\bfrom\b.{1,200}?\b(?:information_schema|mysql\.user|pg_catalog|pg_shadow|sqlite_master|sysobjects|syscolumns)\b/is' => 'Database schema enumeration',
            '/[\'"`)]\s*(?:or|and|xor|\|\||&&)\s*\(?\s*[\'"`]?[\w@.-]*[\'"`]?\s*(?:=|<>|!=|<=?|>=?|\blike\b|\bregexp\b)\s*\(?\s*[\'"`]?[\w@.-]*/i' => 'Quote-based boolean injection',
            '/\b(?:or|and)\s+(\d+)\s*=\s*\1\b/i' => 'Tautology (OR 1=1)',
            '/\b(?:sleep|pg_sleep)\s*\(\s*\d+(?:\.\d+)?\s*\)/i' => 'Time-based blind injection',
            '/\bbenchmark\s*\(\s*\d+\s*,/i' => 'Time-based blind injection (BENCHMARK)',
            '/\bwaitfor\s+delay\s+[\'"]/i' => 'Time-based blind injection (WAITFOR)',
            '/;\s*(?:drop|truncate|alter)\s+(?:table|database|schema)\b/i' => 'Stacked query (DDL)',
            '/;\s*(?:delete\s+from|insert\s+into|update\s+\w+\s+set|exec(?:ute)?\s+xp_)/i' => 'Stacked query (DML)',
            '/\b(?:load_file\s*\(|into\s+(?:out|dump)file\b)/i' => 'File read/write via SQL',
            '/\b(?:extractvalue|updatexml)\s*\(/i' => 'Error-based injection',
            '/@@(?:version|datadir|hostname|basedir)\b/i' => 'Server variable probe',
            '/[\'"`]\s*(?:--|#)\s*$/' => 'Comment-terminated injection',
            '/[\'"`]\s*;\s*--/' => 'Comment-terminated injection',
        ];
    }
}
