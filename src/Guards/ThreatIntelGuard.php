<?php

namespace Shieldwall\Firewall\Guards;

use Illuminate\Http\Request;
use Shieldwall\Firewall\Support\Settings;
use Shieldwall\Firewall\Support\ThreatFeeds;
use Shieldwall\Firewall\Support\Violation;

/**
 * Blocks (or challenges) IPs listed in threat intelligence feeds:
 * Tor exit nodes, Spamhaus DROP, AbuseIPDB and custom lists.
 * Run `php artisan firewall:sync-feeds` on a schedule to keep them fresh.
 */
class ThreatIntelGuard implements Guard
{
    public function __construct(protected ThreatFeeds $feeds) {}

    public function key(): string
    {
        return 'threat_intel';
    }

    public function label(): string
    {
        return 'Threat intelligence feeds';
    }

    public function check(Request $request, Settings $settings): ?Violation
    {
        $feed = $this->feeds->lookup((string) $request->ip());

        if ($feed === null || in_array($feed, (array) $settings->get('guards.threat_intel.ignore_feeds', []), true)) {
            return null;
        }

        return new Violation(
            type: 'threat_intel',
            description: "IP is listed in the \"{$feed}\" threat feed",
            field: 'ip',
            payload: $feed,
            // Being on a list isn't an attack by itself; don't escalate to a ban.
            countsTowardAutoBlock: false,
        );
    }
}
