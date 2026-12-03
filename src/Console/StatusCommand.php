<?php

namespace Shieldwall\Firewall\Console;

use Illuminate\Console\Command;
use Shieldwall\Firewall\Firewall;
use Shieldwall\Firewall\Models\FirewallIp;
use Shieldwall\Firewall\Models\FirewallLog;
use Symfony\Component\Console\Attribute\AsCommand;
use Throwable;

#[AsCommand(name: 'firewall:status')]
class StatusCommand extends Command
{
    protected $signature = 'firewall:status';

    protected $description = 'Show the firewall configuration, IP rules and recent activity';

    public function handle(Firewall $firewall): int
    {
        $settings = $firewall->settings();

        $this->components->twoColumnDetail('<fg=gray>Firewall</>', $settings->enabled('enabled') ? '<fg=green;options=bold>ENABLED</>' : '<fg=red;options=bold>DISABLED</>');
        $this->components->twoColumnDetail('<fg=gray>Mode</>', $settings->get('mode') === 'monitor' ? '<fg=yellow>monitor (log only)</>' : 'block');

        $this->newLine();
        $this->components->twoColumnDetail('<fg=green;options=bold>Guards</>');
        foreach ($firewall->guards() as $guard) {
            $on = (bool) $settings->get('guards.'.$guard->key().'.enabled', true);
            $this->components->twoColumnDetail($guard->label(), $on ? '<fg=green>on</>' : '<fg=gray>off</>');
        }
        $this->components->twoColumnDetail('Brute force (failed logins)', $settings->enabled('guards.login.enabled') ? '<fg=green>on</>' : '<fg=gray>off</>');
        $this->components->twoColumnDetail('Auto-block', $settings->enabled('auto_block.enabled') ? '<fg=green>on</>' : '<fg=gray>off</>');

        try {
            $rules = FirewallIp::query()->active()->orderBy('type')->latest('id')->get();
            $events = FirewallLog::query()->where('created_at', '>=', now()->subDay())->count();
        } catch (Throwable) {
            $this->newLine();
            $this->components->warn('Firewall tables not found. Run php artisan firewall:install.');

            return self::SUCCESS;
        }

        $this->newLine();
        $this->components->twoColumnDetail('<fg=green;options=bold>Activity</>');
        $this->components->twoColumnDetail('Events in the last 24h', (string) $events);

        $this->newLine();
        if ($rules->isEmpty() && empty(config('firewall.whitelist')) && empty(config('firewall.blacklist'))) {
            $this->components->info('No IP rules defined.');

            return self::SUCCESS;
        }

        $rows = $rules->map(fn (FirewallIp $r) => [
            $r->type, $r->ip, $r->source, $r->reason ?? '', $r->expires_at?->diffForHumans() ?? 'never',
        ]);

        foreach (['whitelist', 'blacklist'] as $type) {
            foreach ((array) config('firewall.'.$type, []) as $ip) {
                $rows->push([$type, $ip, 'config', 'config / .env', 'never']);
            }
        }

        $this->table(['List', 'IP / range', 'Source', 'Reason', 'Expires'], $rows);

        return self::SUCCESS;
    }
}
