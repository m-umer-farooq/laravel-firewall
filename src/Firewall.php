<?php

namespace Shieldwall\Firewall;

use Illuminate\Cache\RateLimiter;
use Illuminate\Contracts\Container\Container;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Shieldwall\Firewall\Events\AttackDetected;
use Shieldwall\Firewall\Events\IpBlocked;
use Shieldwall\Firewall\Guards\BotGuard;
use Shieldwall\Firewall\Guards\CountryGuard;
use Shieldwall\Firewall\Guards\CsrfGuard;
use Shieldwall\Firewall\Guards\Guard;
use Shieldwall\Firewall\Guards\LfiGuard;
use Shieldwall\Firewall\Guards\PatternGuard;
use Shieldwall\Firewall\Guards\PhpInjectionGuard;
use Shieldwall\Firewall\Guards\RateLimitGuard;
use Shieldwall\Firewall\Guards\RceGuard;
use Shieldwall\Firewall\Guards\SqlInjectionGuard;
use Shieldwall\Firewall\Guards\UrlGuard;
use Shieldwall\Firewall\Guards\XssGuard;
use Shieldwall\Firewall\Models\FirewallIp;
use Shieldwall\Firewall\Models\FirewallLog;
use Shieldwall\Firewall\Support\CacheStore;
use Shieldwall\Firewall\Support\IpRules;
use Shieldwall\Firewall\Support\Settings;
use Shieldwall\Firewall\Support\Violation;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

class Firewall
{
    /**
     * Built-in guards, in the order they run. Cheap checks first.
     *
     * @var array<int, class-string<Guard>>
     */
    public const GUARDS = [
        CountryGuard::class,
        BotGuard::class,
        UrlGuard::class,
        CsrfGuard::class,
        RateLimitGuard::class,
        SqlInjectionGuard::class,
        XssGuard::class,
        LfiGuard::class,
        RceGuard::class,
        PhpInjectionGuard::class,
    ];

    /**
     * Custom guards registered with Firewall::extend().
     *
     * @var array<int, class-string<Guard>|Guard>
     */
    protected static array $extensions = [];

    /**
     * ID of the log entry written for the current request, shown as the
     * reference on the blocked page so admins can look it up.
     */
    protected ?int $lastLogId = null;

    public function __construct(
        protected Container $container,
        protected Settings $settings,
        protected IpRules $ips,
    ) {}

    /**
     * Register an additional guard. Custom guards are enabled unless a
     * "guards.{key}.enabled" setting is explicitly false.
     */
    public static function extend(string|Guard $guard): void
    {
        static::$extensions[] = $guard;
    }

    public static function flushExtensions(): void
    {
        static::$extensions = [];
    }

    /**
     * @return array<int, Guard>
     */
    public function guards(): array
    {
        return array_map(
            fn ($guard) => $guard instanceof Guard ? $guard : $this->container->make($guard),
            [...self::GUARDS, ...static::$extensions],
        );
    }

    /**
     * Inspect a request. Returns a response when the request must be
     * stopped, or null to let it through.
     */
    public function inspect(Request $request): ?Response
    {
        if (! $this->settings->enabled('enabled') || $this->shouldSkip($request)) {
            return null;
        }

        $ip = (string) $request->ip();

        if ($this->ips->isWhitelisted($ip)) {
            return null;
        }

        // Explicit blacklist entries always block, even in monitor mode.
        if ($rule = $this->ips->findBlacklisted($ip)) {
            $this->ips->recordHit($rule['id']);

            $violation = new Violation('blacklist', 'IP is blacklisted ('.$rule['ip'].')', countsTowardAutoBlock: false);

            if ($this->settings->enabled('log.blacklisted_requests')) {
                $this->log($request, $violation, true);
            }

            return $this->blockedResponse($request, $violation);
        }

        $onDashboard = $this->isDashboardRequest($request);

        foreach ($this->guards() as $guard) {
            if ($onDashboard && $guard instanceof PatternGuard) {
                continue;
            }

            if (! $this->settings->get('guards.'.$guard->key().'.enabled', ! in_array($guard::class, self::GUARDS, true))) {
                continue;
            }

            if (! $violation = $guard->check($request, $this->settings)) {
                continue;
            }

            $blocking = $this->settings->get('mode', 'block') !== 'monitor';

            $this->report($request, $violation, $blocking);

            if ($blocking && $violation->countsTowardAutoBlock) {
                $this->trackForAutoBlock($ip, $violation);
            }

            return $blocking ? $this->blockedResponse($request, $violation) : null;
        }

        return null;
    }

    /**
     * Inspect the response on its way out: intrusion detection based on
     * 404 bursts, and logging of CSRF token mismatches (HTTP 419).
     */
    public function inspectResponse(Request $request, Response $response): void
    {
        if (! $this->settings->enabled('enabled') || $this->shouldSkip($request) || $this->isDashboardRequest($request)) {
            return;
        }

        $status = $response->getStatusCode();

        if ($status !== 404 && $status !== 419) {
            return;
        }

        $ip = (string) $request->ip();

        if ($this->ips->isWhitelisted($ip)) {
            return;
        }

        if ($status === 419 && $this->settings->enabled('guards.csrf.enabled') && $this->settings->enabled('guards.csrf.log_token_mismatch')) {
            // Usually an expired session, so it is logged but never auto-blocks.
            $this->report($request, new Violation('csrf', 'CSRF token mismatch (HTTP 419)', countsTowardAutoBlock: false), true);

            return;
        }

        if ($status === 404 && $this->settings->enabled('guards.scan.enabled')) {
            $max = max(1, (int) $this->settings->get('guards.scan.max_not_found', 30));
            $seconds = max(1, (int) $this->settings->get('guards.scan.per_seconds', 60));

            $limiter = new RateLimiter(CacheStore::store());
            $key = CacheStore::key('scan:'.sha1($ip));

            if ($limiter->hit($key, $seconds) <= $max) {
                return;
            }

            $limiter->clear($key);

            $blocking = $this->settings->get('mode', 'block') !== 'monitor';

            $this->report($request, new Violation(
                type: 'scan',
                description: "Scanning: more than {$max} not-found responses in {$seconds}s",
                field: '(path)',
                payload: Str::limit($request->getPathInfo(), 500),
            ), $blocking);

            if ($blocking) {
                $this->autoBlock($ip, "Scanner: more than {$max} 404s in {$seconds}s");
            }
        }
    }

    /**
     * Log a violation and dispatch the AttackDetected event.
     */
    public function report(Request $request, Violation $violation, bool $blocked): void
    {
        if ($violation->shouldLog) {
            $this->log($request, $violation, $blocked);
        }

        event(new AttackDetected($request, $violation, $blocked));
    }

    protected function log(Request $request, Violation $violation, bool $blocked): void
    {
        if (! $this->settings->enabled('log.enabled')) {
            return;
        }

        try {
            $this->lastLogId = FirewallLog::query()->create([
                'ip' => (string) $request->ip(),
                'type' => $violation->type,
                'blocked' => $blocked,
                'method' => $request->method(),
                'url' => Str::limit($request->fullUrl(), 2000, ''),
                'user_agent' => Str::limit((string) $request->userAgent(), 500, ''),
                'country' => CountryGuard::country($request, $this->settings),
                'user_id' => $this->userId($request),
                'field' => $violation->field ? Str::limit($violation->field, 250, '') : null,
                'payload' => $violation->payload,
                'description' => Str::limit($violation->description, 250, ''),
                'created_at' => now(),
            ])->getKey();
        } catch (Throwable $e) {
            report($e);
        }
    }

    protected function trackForAutoBlock(string $ip, Violation $violation): void
    {
        if (! $this->settings->enabled('auto_block.enabled')) {
            return;
        }

        $attempts = max(1, (int) $this->settings->get('auto_block.attempts', 5));
        $window = max(1, (int) $this->settings->get('auto_block.frequency', 300));

        $limiter = new RateLimiter(CacheStore::store());
        $key = CacheStore::key('ab:'.sha1($ip));

        if ($limiter->hit($key, $window) < $attempts) {
            return;
        }

        $limiter->clear($key);

        $this->autoBlock($ip, "Auto-blocked after {$attempts} violations in {$window}s (last: {$violation->type})");
    }

    /**
     * Blacklist an IP automatically. Repeat offenders escalate: after
     * "auto_block.permanent_after" automatic blocks the ban becomes permanent.
     */
    public function autoBlock(string $ip, string $reason): FirewallIp
    {
        $previous = FirewallIp::query()->where('ip', $ip)->where('type', FirewallIp::BLACKLIST)->first();
        $strikes = ($previous?->strikes ?? 0) + 1;

        $escalateAfter = (int) $this->settings->get('auto_block.permanent_after', 3);
        $minutes = (int) $this->settings->get('auto_block.duration', 60) ?: null;

        if ($escalateAfter > 0 && $strikes >= $escalateAfter) {
            $minutes = null;
            $reason .= " (strike {$strikes}: permanent)";
        } elseif ($strikes > 1) {
            $reason .= " (strike {$strikes})";
        }

        $rule = $this->ips->block($ip, $reason, $minutes, 'auto');
        $rule->forceFill(['strikes' => $strikes])->save();

        event(new IpBlocked($rule));

        return $rule;
    }

    public function blockedResponse(Request $request, Violation $violation): Response
    {
        $status = $violation->status ?? (int) $this->settings->get('response.status', 403);
        $message = $status === 429
            ? 'Too many requests. Please slow down.'
            : (string) $this->settings->get('response.message', 'Access denied.');

        if ($request->expectsJson()) {
            return response()->json(['message' => $message], $status, $violation->headers);
        }

        $view = (string) config('firewall.response.view', 'firewall::blocked');

        if (view()->exists($view)) {
            return response()->view($view, [
                'message' => $message,
                'status' => $status,
                'ip' => $request->ip(),
                'reference' => $this->lastLogId ? '#'.$this->lastLogId : null,
            ], $status, $violation->headers);
        }

        return response($message, $status, $violation->headers);
    }

    /*
    |--------------------------------------------------------------------------
    | Public API (also available through the Firewall facade)
    |--------------------------------------------------------------------------
    */

    public function block(string $ip, ?string $reason = null, ?int $minutes = null, string $source = 'manual'): FirewallIp
    {
        $rule = $this->ips->block($ip, $reason, $minutes, $source);

        event(new IpBlocked($rule));

        return $rule;
    }

    public function unblock(string $ip): bool
    {
        return $this->ips->unblock($ip) > 0;
    }

    public function whitelist(string $ip, ?string $reason = null, ?int $minutes = null): FirewallIp
    {
        return $this->ips->whitelist($ip, $reason, $minutes);
    }

    public function isBlocked(string $ip): bool
    {
        return ! $this->ips->isWhitelisted($ip) && $this->ips->isBlacklisted($ip);
    }

    public function isWhitelisted(string $ip): bool
    {
        return $this->ips->isWhitelisted($ip);
    }

    public function settings(): Settings
    {
        return $this->settings;
    }

    public function ips(): IpRules
    {
        return $this->ips;
    }

    public function isDashboardRequest(Request $request): bool
    {
        if (! config('firewall.dashboard.enabled', true)) {
            return false;
        }

        $path = trim((string) config('firewall.dashboard.path', 'firewall'), '/');

        return $request->is($path, $path.'/*');
    }

    protected function shouldSkip(Request $request): bool
    {
        $paths = array_map(fn ($p) => ltrim((string) $p, '/'), (array) $this->settings->get('skip_paths', []));

        return $paths !== [] && $request->is(...$paths);
    }

    protected function userId(Request $request): ?int
    {
        try {
            $id = $request->user()?->getAuthIdentifier();

            return is_numeric($id) ? (int) $id : null;
        } catch (Throwable) {
            return null;
        }
    }
}
