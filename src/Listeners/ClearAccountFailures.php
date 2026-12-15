<?php

namespace Shieldwall\Firewall\Listeners;

use Illuminate\Auth\Events\Login;
use Shieldwall\Firewall\Support\AccountLockout;

/**
 * A successful login resets the account's failed-attempt counter.
 */
class ClearAccountFailures
{
    public function __construct(protected AccountLockout $lockout) {}

    public function handle(Login $event): void
    {
        if (! $this->lockout->enabled()) {
            return;
        }

        if ($identifier = $this->lockout->identifier(request()->all())) {
            $this->lockout->clear($identifier);
        }
    }
}
