<?php

namespace Shieldwall\Firewall\Console;

use Illuminate\Console\Command;
use Shieldwall\Firewall\Support\Cloudflare;
use Symfony\Component\Console\Attribute\AsCommand;
use Throwable;

#[AsCommand(name: 'firewall:cloudflare-sync')]
class CloudflareSyncCommand extends Command
{
    protected $signature = 'firewall:cloudflare-sync';

    protected $description = 'Mirror the firewall blacklist to Cloudflare IP Access Rules';

    public function handle(Cloudflare $cloudflare): int
    {
        try {
            $result = $cloudflare->sync();
        } catch (Throwable $e) {
            $this->components->error($e->getMessage());

            return self::FAILURE;
        }

        $this->components->info("Cloudflare: {$result['created']} created, {$result['deleted']} removed, {$result['unchanged']} unchanged.");

        if ($result['skipped'] !== []) {
            $this->components->warn('Not supported by Cloudflare (only single IPs, IPv4 /16 and /24, IPv6 /32, /48 and /64): '.implode(', ', $result['skipped']));
        }

        return self::SUCCESS;
    }
}
