<?php

namespace Shieldwall\Firewall\Guards;

class RceGuard extends PatternGuard
{
    public function key(): string
    {
        return 'rce';
    }

    public function label(): string
    {
        return 'Remote command execution';
    }

    protected function patterns(): array
    {
        $sep = '(?:;|\|\|?|&&|`|\$\()';

        return [
            "/{$sep}\s*(?:wget|curl|nc|ncat|netcat|bash|zsh|python[23]?|perl|ruby|powershell|whoami|uname|chmod|nslookup|telnet)\b/i" => 'Shell command chaining',
            "/{$sep}\s*(?:id|whoami|ls|pwd|ifconfig|env)\s*(?:$|;|\||`|\))/i" => 'Shell command chaining',
            "/{$sep}\s*(?:cat|ls|rm|cp|mv|sh|cmd)\s+(?:-|\/|~|\.)/i" => 'Shell command with path argument',
            '/(?:^|[\s;|&`(])\/bin\/(?:ba|z|da|k)?sh\b/i' => 'Shell binary',
            '/\$\{IFS\}/i' => 'IFS evasion',
            '/\$\{\s*(?:jndi|lower|upper|env|sys|::-)[^}]*\}/i' => 'JNDI / Log4Shell lookup',
        ];
    }
}
