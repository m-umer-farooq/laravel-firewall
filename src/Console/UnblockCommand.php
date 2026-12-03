<?php

namespace Shieldwall\Firewall\Console;

use Illuminate\Console\Command;
use Shieldwall\Firewall\Firewall;
use Symfony\Component\Console\Attribute\AsCommand;

#[AsCommand(name: 'firewall:unblock')]
class UnblockCommand extends Command
{
    protected $signature = 'firewall:unblock {ip : The exact IP or range to remove from the blacklist}';

    protected $description = 'Remove an IP address or range from the firewall blacklist';

    public function handle(Firewall $firewall): int
    {
        $ip = (string) $this->argument('ip');

        if ($firewall->unblock($ip)) {
            $this->components->info("{$ip} removed from the blacklist.");

            return self::SUCCESS;
        }

        $this->components->warn("{$ip} was not on the blacklist.");

        if ($firewall->ips()->isBlacklisted($ip)) {
            $this->components->warn('It is still blocked by another rule (a range, wildcard or FIREWALL_BLACKLIST). Run firewall:status to see the rules.');
        }

        return self::SUCCESS;
    }
}
