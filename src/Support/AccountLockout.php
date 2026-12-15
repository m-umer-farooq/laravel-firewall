<?php

namespace Shieldwall\Firewall\Support;

use Illuminate\Cache\RateLimiter;
use Illuminate\Http\Request;
use Throwable;

/**
 * Per-account brute force protection. IP blocking can't stop a botnet that
 * tries one password per IP against the same account; counting failures per
 * username/e-mail can.
 */
class AccountLockout
{
    public function __construct(protected Settings $settings) {}

    public function enabled(): bool
    {
        return $this->settings->enabled('enabled') && $this->settings->enabled('guards.account_lockout.enabled');
    }

    /**
     * The login identifier (e-mail, username...) from credentials or a request.
     */
    public function identifier(array $data): ?string
    {
        foreach ((array) $this->settings->get('guards.account_lockout.fields', ['email', 'username']) as $field) {
            $value = $data[$field] ?? null;

            if (is_string($value) && trim($value) !== '') {
                return mb_strtolower(trim($value));
            }
        }

        return null;
    }

    /**
     * Record a failed login. Returns true when the account just got locked.
     */
    public function failed(string $identifier): bool
    {
        $max = max(1, (int) $this->settings->get('guards.account_lockout.max_attempts', 20));
        $window = max(1, (int) $this->settings->get('guards.account_lockout.decay_minutes', 15)) * 60;

        $limiter = new RateLimiter(CacheStore::store());
        $key = $this->key('attempts', $identifier);

        if ($limiter->hit($key, $window) < $max) {
            return false;
        }

        $limiter->clear($key);

        $minutes = max(1, (int) $this->settings->get('guards.account_lockout.lockout_minutes', 30));
        CacheStore::store()->put($this->key('locked', $identifier), time() + $minutes * 60, $minutes * 60);

        return true;
    }

    /**
     * Unix time the lock ends, or null when the account isn't locked.
     */
    public function lockedUntil(string $identifier): ?int
    {
        try {
            $until = CacheStore::store()->get($this->key('locked', $identifier));
        } catch (Throwable) {
            return null;
        }

        return is_numeric($until) && (int) $until > time() ? (int) $until : null;
    }

    public function clear(string $identifier): void
    {
        try {
            (new RateLimiter(CacheStore::store()))->clear($this->key('attempts', $identifier));
        } catch (Throwable) {
            //
        }
    }

    public function unlock(string $identifier): void
    {
        $this->clear($identifier);

        CacheStore::store()->forget($this->key('locked', mb_strtolower(trim($identifier))));
    }

    public function isLoginRequest(Request $request): bool
    {
        $paths = array_map(fn ($p) => ltrim((string) $p, '/'), (array) $this->settings->get('guards.account_lockout.paths', ['login']));

        return $request->isMethod('POST') && $paths !== [] && $request->is(...$paths);
    }

    protected function key(string $kind, string $identifier): string
    {
        return CacheStore::key("acct-{$kind}:".sha1($identifier));
    }
}
