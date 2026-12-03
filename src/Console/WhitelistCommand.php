<?php

namespace Shieldwall\Firewall\Console;

use Illuminate\Console\Command;
use Shieldwall\Firewall\Firewall;
use Shieldwall\Firewall\Models\FirewallIp;
use Shieldwall\Firewall\Support\IpMatcher;
use Symfony\Component\Console\Attribute\AsCommand;

#[AsCommand(name: 'firewall:whitelist')]
class WhitelistCommand extends Command
{
    protected $signature = 'firewall:whitelist
        {ip : IP address, CIDR range or wildcard}
        {--reason= : Reason shown in the dashboard}
        {--remove : Remove the IP from the whitelist instead}';

    protected $description = 'Add an IP address or range to the firewall whitelist';

    public function handle(Firewall $firewall): int
    {
        $ip = (string) $this->argument('ip');

        if ($this->option('remove')) {
            $removed = $firewall->ips()->remove($ip, FirewallIp::WHITELIST);
            $this->components->info($removed ? "{$ip} removed from the whitelist." : "{$ip} was not on the whitelist.");

            return self::SUCCESS;
        }

        if (! IpMatcher::isValidRule($ip)) {
            $this->components->error("\"{$ip}\" is not a valid IP, CIDR range or wildcard.");

            return self::FAILURE;
        }

        $firewall->ips()->whitelist($ip, $this->option('reason') ?: 'Added from the console', null, 'console');

        $this->components->info("{$ip} whitelisted. It will bypass every firewall check.");

        return self::SUCCESS;
    }
}
