<?php

namespace Shieldwall\Firewall\Guards;

class XssGuard extends PatternGuard
{
    public function key(): string
    {
        return 'xss';
    }

    public function label(): string
    {
        return 'Cross-site scripting (XSS)';
    }

    protected function patterns(): array
    {
        return [
            '/<\s*script\b/i' => 'Script tag',
            '/<\s*\/?\s*(?:iframe|frame|frameset|object|embed|applet|base|meta|svg|math|isindex|template)\b/i' => 'Dangerous HTML tag',
            '/<\s*\/?[a-z][^>]*?\bon[a-z]{3,}\s*=/i' => 'Inline event handler',
            '/(?:^|[\s"\'`=(<])(?:javascript|vbscript|livescript)\s*:\S/i' => 'Script URI scheme',
            '/\bdata\s*:\s*text\/html/i' => 'HTML data URI',
            '/\b(?:document\s*\.\s*(?:cookie|domain|write)|window\s*\.\s*location|\.innerHTML\s*=)/i' => 'DOM manipulation',
            '/\bsrcdoc\s*=/i' => 'srcdoc attribute',
            '/\bstyle\s*=[^>]*\bexpression\s*\(/i' => 'CSS expression',
        ];
    }
}
