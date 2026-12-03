<?php

namespace Shieldwall\Firewall\Console;

use Illuminate\Console\Command;
use Shieldwall\Firewall\Models\FirewallIp;
use Shieldwall\Firewall\Models\FirewallLog;
use Shieldwall\Firewall\Support\IpRules;
use Shieldwall\Firewall\Support\Settings;
use Symfony\Component\Console\Attribute\AsCommand;

#[AsCommand(name: 'firewall:prune')]
class PruneCommand extends Command
{
    protected $signature = 'firewall:prune {--days= : Override the retention period from settings}';

    protected $description = 'Delete old firewall events and expired IP rules';

    public function handle(Settings $settings, IpRules $ips): int
    {
        $days = (int) ($this->option('days') ?? $settings->get('log.retention_days', 30));
        $days = max(1, $days);

        $logs = FirewallLog::query()->where('created_at', '<', now()->subDays($days))->delete();
        // Expired rules are kept for the retention period so repeat offenders
        // still escalate (auto_block.permanent_after), then removed.
        $rules = FirewallIp::query()->whereNotNull('expires_at')->where('expires_at', '<=', now()->subDays($days))->delete();

        $ips->flush();

        $this->components->info("Deleted {$logs} events older than {$days} days and {$rules} IP rules that expired more than {$days} days ago.");

        return self::SUCCESS;
    }
}
