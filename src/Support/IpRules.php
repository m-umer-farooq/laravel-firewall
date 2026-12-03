<?php

namespace Shieldwall\Firewall\Support;

use Illuminate\Support\Carbon;
use Shieldwall\Firewall\Models\FirewallIp;
use Throwable;

/**
 * Whitelist / blacklist lookups backed by config + the firewall_ips table.
 */
class IpRules
{
    protected ?array $rules = null;

    /**
     * Active DB rules, cached. Each item: [id, ip, type, expires_at(ts|null)].
     */
    public function rules(): array
    {
        if ($this->rules !== null) {
            return $this->rules;
        }

        try {
            $rules = CacheStore::store()->rememberForever(CacheStore::key('ips'), function () {
                return FirewallIp::query()->active()->get(['id', 'ip', 'type', 'expires_at'])
                    ->map(fn (FirewallIp $r) => [
                        'id' => $r->id,
                        'ip' => $r->ip,
                        'type' => $r->type,
                        'expires_at' => $r->expires_at?->getTimestamp(),
                    ])->all();
            });
        } catch (Throwable) {
            $rules = [];
        }

        $now = Carbon::now()->getTimestamp();

        return $this->rules = array_values(array_filter(
            $rules,
            fn (array $r) => $r['expires_at'] === null || $r['expires_at'] > $now,
        ));
    }

    public function isWhitelisted(string $ip): bool
    {
        return IpMatcher::matchesAny($ip, config('firewall.whitelist', []))
            || $this->findRule($ip, FirewallIp::WHITELIST) !== null;
    }

    public function isBlacklisted(string $ip): bool
    {
        return $this->findBlacklisted($ip) !== null;
    }

    /**
     * Returns the matching rule, ['id' => null, ...] for config rules, or null.
     */
    public function findBlacklisted(string $ip): ?array
    {
        foreach (config('firewall.blacklist', []) as $rule) {
            if (IpMatcher::matches($ip, (string) $rule)) {
                return ['id' => null, 'ip' => $rule, 'type' => FirewallIp::BLACKLIST, 'expires_at' => null];
            }
        }

        return $this->findRule($ip, FirewallIp::BLACKLIST);
    }

    protected function findRule(string $ip, string $type): ?array
    {
        foreach ($this->rules() as $rule) {
            if ($rule['type'] === $type && IpMatcher::matches($ip, $rule['ip'])) {
                return $rule;
            }
        }

        return null;
    }

    public function block(string $ip, ?string $reason = null, ?int $minutes = null, string $source = 'manual'): FirewallIp
    {
        return $this->store($ip, FirewallIp::BLACKLIST, $reason, $minutes, $source);
    }

    public function whitelist(string $ip, ?string $reason = null, ?int $minutes = null, string $source = 'manual'): FirewallIp
    {
        return $this->store($ip, FirewallIp::WHITELIST, $reason, $minutes, $source);
    }

    public function unblock(string $ip): int
    {
        return $this->remove($ip, FirewallIp::BLACKLIST);
    }

    public function remove(string $ip, ?string $type = null): int
    {
        $deleted = FirewallIp::query()
            ->where('ip', $ip)
            ->when($type, fn ($q) => $q->where('type', $type))
            ->delete();

        $this->flush();

        return $deleted;
    }

    public function recordHit(?int $id): void
    {
        if ($id === null) {
            return;
        }

        try {
            FirewallIp::query()->whereKey($id)->increment('hits');
        } catch (Throwable) {
            //
        }
    }

    public function flush(): void
    {
        $this->rules = null;

        try {
            CacheStore::store()->forget(CacheStore::key('ips'));
        } catch (Throwable) {
            //
        }
    }

    protected function store(string $ip, string $type, ?string $reason, ?int $minutes, string $source): FirewallIp
    {
        $rule = FirewallIp::query()->updateOrCreate(
            ['ip' => trim($ip), 'type' => $type],
            [
                'reason' => $reason,
                'source' => $source,
                'expires_at' => $minutes ? Carbon::now()->addMinutes($minutes) : null,
            ],
        );

        $this->flush();

        return $rule;
    }
}
