<?php

namespace Shieldwall\Firewall\Guards;

use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Shieldwall\Firewall\Support\Settings;
use Shieldwall\Firewall\Support\Violation;

class BotGuard implements Guard
{
    public function key(): string
    {
        return 'bots';
    }

    public function label(): string
    {
        return 'Malicious bots / scanners';
    }

    public function check(Request $request, Settings $settings): ?Violation
    {
        $agent = trim((string) $request->userAgent());

        if ($agent === '') {
            return $settings->enabled('guards.bots.block_empty')
                ? new Violation('bots', 'Empty user agent')
                : null;
        }

        foreach ((array) $settings->get('guards.bots.patterns', []) as $pattern) {
            $pattern = (string) $pattern;

            $hit = str_contains($pattern, '*')
                ? Str::is(strtolower($pattern), strtolower($agent))
                : str_contains(strtolower($agent), strtolower($pattern));

            if ($pattern !== '' && $hit) {
                return new Violation('bots', "Blocked user agent ({$pattern})", 'User-Agent', Str::limit($agent, 500));
            }
        }

        return null;
    }
}
