<?php

namespace Shieldwall\Firewall\Guards;

/**
 * Server-side template injection: Jinja/Twig/Blade-style expressions,
 * Spring EL, Freemarker, ERB and Razor payloads.
 */
class SstiGuard extends PatternGuard
{
    public function key(): string
    {
        return 'ssti';
    }

    public function label(): string
    {
        return 'Template injection (SSTI)';
    }

    protected function patterns(): array
    {
        return [
            '/\{\{[^}]{0,200}(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|__import__|__init__|_self\.env|lipsum|cycler|joiner|request\.application|config\.items|self\._TemplateReference|registerUndefinedFilterCallback)/i' => 'Template sandbox escape',
            '/\{\{\s*[\d\'"]+\s*[*+\/-]\s*[\d\'"]+\s*\}\}/' => 'Template expression probe ({{7*7}})',
            '/\{\{[^}]{0,200}\b(?:system|exec|shell_exec|passthru|popen|proc_open|eval|file_get_contents)\s*\(/i' => 'Template expression calling a dangerous function',
            '/[$#*@]\{\s*T\s*\(\s*java\./i' => 'Spring expression language (SpEL)',
            '/\$\{\s*[\d]+\s*[*+]\s*[\d]+\s*\}/' => 'Expression language probe (${7*7})',
            '/<#assign\b[^>]*\?new\s*\(|freemarker\.template\.utility\.(?:Execute|ObjectConstructor)/i' => 'Freemarker code execution',
            '/<%=?\s*(?:system|`|exec|IO\.popen|File\.(?:open|read)|Runtime)/i' => 'ERB / JSP code execution',
            '/@\(\s*System\.(?:Diagnostics|IO)\./i' => 'Razor code execution',
            '/#set\s*\(\s*\$\w+\s*=\s*["\']?[^)]*\.getClass\(\)/i' => 'Velocity code execution',
        ];
    }
}
