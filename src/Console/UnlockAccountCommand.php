<?php

namespace Shieldwall\Firewall\Console;

use Illuminate\Console\Command;
use Shieldwall\Firewall\Support\AccountLockout;
use Symfony\Component\Console\Attribute\AsCommand;

#[AsCommand(name: 'firewall:unlock-account')]
class UnlockAccountCommand extends Command
{
    protected $signature = 'firewall:unlock-account {identifier : E-mail or username of the locked account}';

    protected $description = 'Lift a per-account brute force lockout';

    public function handle(AccountLockout $lockout): int
    {
        $identifier = (string) $this->argument('identifier');
        $lockout->unlock($identifier);

        $this->components->info("{$identifier} can log in again.");

        return self::SUCCESS;
    }
}
