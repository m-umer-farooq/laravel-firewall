<?php

namespace Shieldwall\Firewall\Guards;

use Illuminate\Http\Request;
use Shieldwall\Firewall\Support\AccountLockout;
use Shieldwall\Firewall\Support\Settings;
use Shieldwall\Firewall\Support\Violation;

/**
 * Rejects login attempts for an account that is temporarily locked after
 * too many failed logins (from any number of IPs).
 */
class AccountLockoutGuard implements Guard
{
    public function __construct(protected AccountLockout $lockout) {}

    public function key(): string
    {
        return 'account_lockout';
    }

    public function label(): string
    {
        return 'Account lockout (per username)';
    }

    public function check(Request $request, Settings $settings): ?Violation
    {
        if (! $this->lockout->isLoginRequest($request)) {
            return null;
        }

        $identifier = $this->lockout->identifier($request->all());

        if ($identifier === null || ! $until = $this->lockout->lockedUntil($identifier)) {
            return null;
        }

        return new Violation(
            type: 'account_lockout',
            description: 'Login attempt for a temporarily locked account',
            field: 'account',
            payload: $identifier,
            status: 429,
            // The person behind this IP may be the account owner, so never ban.
            countsTowardAutoBlock: false,
            shouldLog: false,
            headers: ['Retry-After' => max(1, $until - time())],
        );
    }
}
