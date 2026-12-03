<?php

namespace Shieldwall\Firewall\Console;

use Illuminate\Console\Command;
use Symfony\Component\Console\Attribute\AsCommand;

#[AsCommand(name: 'firewall:install')]
class InstallCommand extends Command
{
    protected $signature = 'firewall:install
        {--force : Overwrite an existing config/firewall.php}
        {--no-migrate : Skip running the migrations}';

    protected $description = 'Install the firewall: publish the config and create its database tables';

    public function handle(): int
    {
        $this->components->info('Installing Shieldwall Firewall.');

        $this->callSilently('vendor:publish', [
            '--tag' => 'firewall-config',
            '--force' => (bool) $this->option('force'),
        ]);
        $this->components->task('Published config/firewall.php');

        if (! $this->option('no-migrate')) {
            $this->components->task('Created firewall tables', function () {
                return $this->callSilently('migrate', ['--force' => true]) === 0;
            });
        }

        $path = trim((string) config('firewall.dashboard.path', 'firewall'), '/');

        $scope = config('firewall.middleware.global', true)
            ? 'every request'
            : 'the "'.implode('", "', (array) config('firewall.middleware.groups', [])).'" middleware groups';

        $this->newLine();
        $this->components->info("Done. The firewall is now protecting {$scope}.");
        $this->components->bulletList([
            'Dashboard: '.rtrim((string) config('app.url'), '/').'/'.$path.' (local environment only by default)',
            'Allow production access by defining the "viewFirewall" gate (see README).',
            'Schedule log cleanup: Schedule::command(\'firewall:prune\')->daily();',
            'Whitelist your own IP: php artisan firewall:whitelist <ip>',
        ]);

        return self::SUCCESS;
    }
}
