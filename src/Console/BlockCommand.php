<?php

namespace Shieldwall\Firewall\Console;

use Illuminate\Console\Command;
use Shieldwall\Firewall\Firewall;
use Shieldwall\Firewall\Support\IpMatcher;
use Symfony\Component\Console\Attribute\AsCommand;

#[AsCommand(name: 'firewall:block')]
class BlockCommand extends Command
{
    protected $signature = 'firewall:block
        {ip : IP address, CIDR range or wildcard}
        {--minutes= : Block duration in minutes (default: permanent)}
        {--reason= : Reason shown in the dashboard}';

    protected $description = 'Add an IP address or range to the firewall blacklist';

    public function handle(Firewall $firewall): int
    {
        $ip = (string) $this->argument('ip');

        if (! IpMatcher::isValidRule($ip)) {
            $this->components->error("\"{$ip}\" is not a valid IP, CIDR range or wildcard.");

            return self::FAILURE;
        }

        $minutes = $this->option('minutes') !== null ? (int) $this->option('minutes') : null;

        $firewall->block($ip, $this->option('reason') ?: 'Blocked from the console', $minutes ?: null, 'console');

        $this->components->info("{$ip} blacklisted ".($minutes ? "for {$minutes} minutes." : 'permanently.'));

        return self::SUCCESS;
    }
}
