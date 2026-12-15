<?php

namespace Shieldwall\Firewall\Console;

use Illuminate\Console\Command;
use Shieldwall\Firewall\Support\ThreatFeeds;
use Symfony\Component\Console\Attribute\AsCommand;

#[AsCommand(name: 'firewall:sync-feeds')]
class SyncFeedsCommand extends Command
{
    protected $signature = 'firewall:sync-feeds {feed? : Only sync this feed}';

    protected $description = 'Download the threat intelligence feeds (Tor, Spamhaus DROP, AbuseIPDB...)';

    public function handle(ThreatFeeds $feeds): int
    {
        if ($feeds->feeds() === []) {
            $this->components->warn('No threat feeds are enabled in config/firewall.php (guards.threat_intel.feeds).');

            return self::SUCCESS;
        }

        $failed = false;

        foreach ($feeds->sync($this->argument('feed')) as $name => $result) {
            if (is_int($result)) {
                $this->components->twoColumnDetail($name, "<fg=green>{$result} entries</>");
            } else {
                $failed = true;
                $this->components->twoColumnDetail($name, "<fg=red>failed: {$result}</>");
            }
        }

        if (! config('firewall.guards.threat_intel.enabled')) {
            $this->newLine();
            $this->components->info('Feeds downloaded. Turn on "Threat intelligence" in the dashboard (or guards.threat_intel.enabled) to start blocking.');
        }

        return $failed ? self::FAILURE : self::SUCCESS;
    }
}
