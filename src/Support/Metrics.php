<?php

namespace Shieldwall\Firewall\Support;

use Throwable;

/**
 * Monotonic per-type event counters for the Prometheus endpoint. Kept in
 * the cache store so they survive log pruning; they reset if the cache is
 * flushed, which Prometheus handles as a counter reset.
 */
final class Metrics
{
    public static function increment(string $type, bool $blocked): void
    {
        if (! config('firewall.metrics.enabled', false)) {
            return;
        }

        try {
            $store = CacheStore::store();
            $key = self::key($type, $blocked);

            $store->add($key, 0);
            $store->increment($key);

            // Remember which types we've seen, so new custom guards show up.
            $types = (array) $store->get(CacheStore::key('metrics:types'), []);
            if (! in_array($type, $types, true)) {
                $types[] = $type;
                $store->forever(CacheStore::key('metrics:types'), $types);
            }
        } catch (Throwable) {
            // Metrics must never break a request.
        }
    }

    /**
     * @return array<string, array{blocked: int, allowed: int}>
     */
    public static function counters(): array
    {
        try {
            $store = CacheStore::store();
            $types = array_unique([...array_keys(Labels::TYPES), ...(array) $store->get(CacheStore::key('metrics:types'), [])]);
        } catch (Throwable) {
            return [];
        }

        $counters = [];

        foreach ($types as $type) {
            $counters[$type] = [
                'blocked' => (int) $store->get(self::key($type, true), 0),
                'allowed' => (int) $store->get(self::key($type, false), 0),
            ];
        }

        ksort($counters);

        return $counters;
    }

    private static function key(string $type, bool $blocked): string
    {
        return CacheStore::key('metrics:events:'.$type.':'.($blocked ? '1' : '0'));
    }
}
