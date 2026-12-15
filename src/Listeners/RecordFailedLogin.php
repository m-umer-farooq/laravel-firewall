<?php

namespace Shieldwall\Firewall\Listeners;

use Illuminate\Auth\Events\Failed;
use Illuminate\Cache\RateLimiter;
use Illuminate\Support\Arr;
use Illuminate\Support\Str;
use Shieldwall\Firewall\Firewall;
use Shieldwall\Firewall\Support\AccountLockout;
use Shieldwall\Firewall\Support\CacheStore;
use Shieldwall\Firewall\Support\Violation;

/**
 * Brute force protection: block an IP after too many failed logins.
 */
class RecordFailedLogin
{
    public function __construct(protected Firewall $firewall, protected AccountLockout $lockout) {}

    public function handle(Failed $event): void
    {
        $settings = $this->firewall->settings();

        if (! $settings->enabled('enabled')) {
            return;
        }

        $request = request();
        $ip = (string) $request->ip();

        if ($ip === '' || $this->firewall->isWhitelisted($ip)) {
            return;
        }

        $this->recordAccountFailure($event, $request);

        if (! $settings->enabled('guards.login.enabled')) {
            return;
        }

        $max = max(1, (int) $settings->get('guards.login.max_attempts', 10));
        $minutes = max(1, (int) $settings->get('guards.login.decay_minutes', 15));

        $limiter = new RateLimiter(CacheStore::store());
        $key = CacheStore::key('login:'.sha1($ip));

        if ($limiter->hit($key, $minutes * 60) < $max) {
            return;
        }

        $limiter->clear($key);

        // Never store the password itself.
        $identifier = collect(Arr::except($event->credentials, ['password']))
            ->filter(fn ($v) => is_scalar($v))
            ->map(fn ($v, $k) => "{$k}={$v}")
            ->implode(', ');

        $blocking = $settings->get('mode', 'block') !== 'monitor';

        $this->firewall->report($request, new Violation(
            type: 'login',
            description: "{$max} failed login attempts within {$minutes} minutes",
            field: 'credentials',
            payload: Str::limit($identifier, 500),
        ), $blocking);

        if ($blocking) {
            $this->firewall->autoBlock($ip, "Brute force: {$max} failed logins in {$minutes} min");
        }
    }

    /**
     * Per-account counter: lock the account after too many failures, no
     * matter how many IPs they came from (credential stuffing, botnets).
     */
    protected function recordAccountFailure(Failed $event, $request): void
    {
        if (! $this->lockout->enabled() || ! $identifier = $this->lockout->identifier((array) $event->credentials)) {
            return;
        }

        if (! $this->lockout->failed($identifier)) {
            return;
        }

        $settings = $this->firewall->settings();
        $max = (int) $settings->get('guards.account_lockout.max_attempts', 20);
        $minutes = (int) $settings->get('guards.account_lockout.lockout_minutes', 30);

        $this->firewall->report($request, new Violation(
            type: 'account_lockout',
            description: "Account locked for {$minutes} min after {$max} failed logins",
            field: 'account',
            payload: Str::limit($identifier, 250),
            countsTowardAutoBlock: false,
        ), true);
    }
}
