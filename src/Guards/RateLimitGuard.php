<?php

namespace Shieldwall\Firewall\Guards;

use Illuminate\Cache\RateLimiter;
use Illuminate\Http\Request;
use Shieldwall\Firewall\Support\CacheStore;
use Shieldwall\Firewall\Support\Settings;
use Shieldwall\Firewall\Support\Violation;

/**
 * Per-IP rate limiting: one global limit plus optional per-endpoint rules
 * for public pages and APIs ("api/* 120 60" = 120 requests per 60s).
 */
class RateLimitGuard implements Guard
{
    public function key(): string
    {
        return 'rate_limit';
    }

    public function label(): string
    {
        return 'Rate limiting (global + endpoints)';
    }

    public function check(Request $request, Settings $settings): ?Violation
    {
        $ip = (string) $request->ip();
        $limiter = new RateLimiter(CacheStore::store());

        // Endpoint rule first: it is usually the tighter one.
        if ($rule = static::matchingRule($request, (array) $settings->get('guards.rate_limit.rules', []))) {
            [$pattern, $max, $seconds] = $rule;

            if ($violation = $this->hit($limiter, 'rl:'.sha1($ip.'|'.$pattern), $max, $seconds, "endpoint \"{$pattern}\"")) {
                return $violation;
            }
        }

        $max = max(1, (int) $settings->get('guards.rate_limit.max_requests', 300));
        $seconds = max(1, (int) $settings->get('guards.rate_limit.per_seconds', 60));

        return $this->hit($limiter, 'rl:'.sha1($ip), $max, $seconds, 'global limit');
    }

    protected function hit(RateLimiter $limiter, string $key, int $max, int $seconds, string $scope): ?Violation
    {
        $key = CacheStore::key($key);
        $hits = $limiter->hit($key, $seconds);

        if ($hits <= $max) {
            return null;
        }

        return new Violation(
            type: 'rate_limit',
            description: "More than {$max} requests in {$seconds}s ({$scope})",
            status: 429,
            // Exceeding a limit is noisy rather than malicious: don't feed
            // auto-block, and log only the first rejected request per window.
            countsTowardAutoBlock: false,
            shouldLog: $hits === $max + 1,
            headers: ['Retry-After' => max(1, $limiter->availableIn($key))],
        );
    }

    /**
     * Parse "path max seconds" rules and return the first one matching the request.
     *
     * @return array{0: string, 1: int, 2: int}|null
     */
    public static function matchingRule(Request $request, array $rules): ?array
    {
        foreach ($rules as $line) {
            if (! $rule = static::parseRule((string) $line)) {
                continue;
            }

            if ($request->is($rule[0])) {
                return $rule;
            }
        }

        return null;
    }

    /**
     * @return array{0: string, 1: int, 2: int}|null
     */
    public static function parseRule(string $line): ?array
    {
        $parts = preg_split('/[\s|]+/', trim($line)) ?: [];

        if (count($parts) !== 3 || ! ctype_digit($parts[1]) || ! ctype_digit($parts[2]) || (int) $parts[1] < 1 || (int) $parts[2] < 1) {
            return null;
        }

        return [ltrim($parts[0], '/') ?: '/', (int) $parts[1], (int) $parts[2]];
    }
}
