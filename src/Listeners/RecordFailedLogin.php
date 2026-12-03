<?php

namespace Shieldwall\Firewall\Listeners;

use Illuminate\Auth\Events\Failed;
use Illuminate\Cache\RateLimiter;
use Illuminate\Support\Arr;
use Illuminate\Support\Str;
use Shieldwall\Firewall\Firewall;
use Shieldwall\Firewall\Support\CacheStore;
use Shieldwall\Firewall\Support\Violation;

/**
 * Brute force protection: block an IP after too many failed logins.
 */
class RecordFailedLogin
{
    public function __construct(protected Firewall $firewall) {}

    public function handle(Failed $event): void
    {
        $settings = $this->firewall->settings();

        if (! $settings->enabled('enabled') || ! $settings->enabled('guards.login.enabled')) {
            return;
        }

        $request = request();
        $ip = (string) $request->ip();

        if ($ip === '' || $this->firewall->isWhitelisted($ip)) {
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
}
