<?php

namespace Shieldwall\Firewall\Console;

use Illuminate\Console\Command;
use Shieldwall\Firewall\Models\FirewallSetting;
use Shieldwall\Firewall\Support\Settings;
use Symfony\Component\Console\Attribute\AsCommand;

#[AsCommand(name: 'firewall:reset-settings')]
class ResetSettingsCommand extends Command
{
    protected $signature = 'firewall:reset-settings
        {key? : Reset a single setting, e.g. admin.allowed_ips}
        {--force : Skip the confirmation}';

    protected $description = 'Discard settings saved from the dashboard and fall back to config/firewall.php';

    public function handle(Settings $settings): int
    {
        $key = $this->argument('key');

        if ($key !== null && ! array_key_exists($key, Settings::SCHEMA)) {
            $this->components->error("Unknown setting \"{$key}\".");

            return self::FAILURE;
        }

        if (! $this->option('force') && ! $this->confirm($key ? "Reset \"{$key}\" to its config value?" : 'Reset ALL dashboard settings to config values?', true)) {
            return self::SUCCESS;
        }

        if ($key !== null) {
            FirewallSetting::query()->where('key', $key)->delete();
            $settings->flush();
        } else {
            $settings->reset();
        }

        $this->components->info($key ? "\"{$key}\" reset." : 'All dashboard settings reset.');

        return self::SUCCESS;
    }
}
