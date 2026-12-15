<?php

namespace Shieldwall\Firewall\Console;

use Illuminate\Console\Command;
use InvalidArgumentException;
use Shieldwall\Firewall\Support\RuleTransfer;
use Symfony\Component\Console\Attribute\AsCommand;

#[AsCommand(name: 'firewall:import')]
class ImportCommand extends Command
{
    protected $signature = 'firewall:import
        {path : JSON file created by firewall:export}
        {--replace : Delete existing IP rules first}
        {--without-settings : Ignore settings in the file}';

    protected $description = 'Import IP rules and dashboard settings from JSON';

    public function handle(RuleTransfer $transfer): int
    {
        $path = (string) $this->argument('path');

        if (! is_file($path)) {
            $this->components->error("File {$path} not found.");

            return self::FAILURE;
        }

        if ($this->option('replace') && ! $this->confirm('This deletes every existing IP rule first. Continue?', true)) {
            return self::FAILURE;
        }

        try {
            $result = $transfer->import(
                (array) json_decode((string) file_get_contents($path), true, 512, JSON_THROW_ON_ERROR),
                replace: (bool) $this->option('replace'),
                withSettings: ! $this->option('without-settings'),
            );
        } catch (\JsonException|InvalidArgumentException $e) {
            $this->components->error('Invalid import file: '.$e->getMessage());

            return self::FAILURE;
        }

        $this->components->info("Imported {$result['ips']} IP rules and {$result['settings']} settings.");

        if ($result['invalid'] !== []) {
            $this->components->warn('Skipped invalid entries: '.implode(', ', $result['invalid']));
        }

        return self::SUCCESS;
    }
}
