<?php

namespace Shieldwall\Firewall\Console;

use Illuminate\Console\Command;
use Shieldwall\Firewall\Support\RuleTransfer;
use Symfony\Component\Console\Attribute\AsCommand;

#[AsCommand(name: 'firewall:export')]
class ExportCommand extends Command
{
    protected $signature = 'firewall:export
        {path? : File to write (default: print to stdout)}
        {--without-settings : Only export IP rules}';

    protected $description = 'Export IP rules and dashboard settings as JSON';

    public function handle(RuleTransfer $transfer): int
    {
        $json = json_encode($transfer->export(! $this->option('without-settings')), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);

        if ($path = $this->argument('path')) {
            file_put_contents($path, $json.PHP_EOL);
            $this->components->info("Exported to {$path}.");
        } else {
            $this->line($json);
        }

        return self::SUCCESS;
    }
}
