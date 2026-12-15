<?php

namespace Shieldwall\Firewall\Support;

use Illuminate\Support\Facades\Http;
use RuntimeException;
use Throwable;

/**
 * Threat intelligence feeds (Tor exit nodes, Spamhaus DROP, AbuseIPDB and
 * any plain-text or JSON IP list). `firewall:sync-feeds` downloads them and
 * compiles one lookup index into the cache store:
 *
 *  - exact IPs in a hash map (O(1))
 *  - CIDR ranges merged and sorted, searched with a binary search
 *
 * so checking an IP costs microseconds even with tens of thousands of entries.
 */
class ThreatFeeds
{
    /**
     * In-process copy of the index, reused while its version is unchanged
     * (helps long-running workers such as Octane).
     */
    protected static ?array $memo = null;

    /**
     * @return array<string, array<string, mixed>> enabled feeds, by name
     */
    public function feeds(): array
    {
        return array_filter(
            (array) config('firewall.guards.threat_intel.feeds', []),
            fn ($feed) => is_array($feed) && ($feed['enabled'] ?? true) && ! empty($feed['url']),
        );
    }

    /**
     * Download and compile the feeds. Returns [feed => entry count | error].
     *
     * @return array<string, int|string>
     */
    public function sync(?string $only = null): array
    {
        $results = [];
        $store = CacheStore::store();

        foreach ($this->feeds() as $name => $feed) {
            if ($only !== null && $only !== $name) {
                continue;
            }

            try {
                $entries = $this->parse($this->download($feed));

                $store->forever(CacheStore::key('feed:'.$name), $entries);
                $store->forever(CacheStore::key('feed-meta:'.$name), ['count' => count($entries), 'synced_at' => time(), 'error' => null]);

                $results[$name] = count($entries);
            } catch (Throwable $e) {
                // Keep the previous copy of a feed that failed to download.
                $meta = (array) $store->get(CacheStore::key('feed-meta:'.$name), []);
                $store->forever(CacheStore::key('feed-meta:'.$name), ['error' => $e->getMessage()] + $meta + ['count' => 0, 'synced_at' => null]);

                $results[$name] = $e->getMessage();
            }
        }

        $this->compile();

        return $results;
    }

    /**
     * Rebuild the lookup index from the per-feed entries in the cache.
     */
    public function compile(): void
    {
        $store = CacheStore::store();
        $exact = [];
        $ranges = ['4' => [], '6' => []];

        foreach (array_keys($this->feeds()) as $name) {
            foreach ((array) $store->get(CacheStore::key('feed:'.$name), []) as $entry) {
                if (! str_contains($entry, '/')) {
                    $packed = @inet_pton($entry);

                    if ($packed !== false) {
                        $exact[$packed] ??= $name;
                    }

                    continue;
                }

                if ($range = self::range($entry)) {
                    $ranges[strlen($range[0]) === 4 ? '4' : '6'][] = [$range[0], $range[1], $name];
                }
            }
        }

        $index = [
            'version' => bin2hex(random_bytes(8)),
            'exact' => $exact,
            'ranges' => array_map([self::class, 'merge'], $ranges),
        ];

        $store->forever(CacheStore::key('feeds:index'), $index);
        $store->forever(CacheStore::key('feeds:version'), $index['version']);

        static::$memo = $index;
    }

    /**
     * Name of the feed that lists this IP, or null.
     */
    public function lookup(string $ip): ?string
    {
        $packed = @inet_pton($ip);

        if ($packed === false || ! $index = $this->index()) {
            return null;
        }

        if (isset($index['exact'][$packed])) {
            return $index['exact'][$packed];
        }

        $ranges = $index['ranges'][strlen($packed) === 4 ? '4' : '6'] ?? [];
        $low = 0;
        $high = count($ranges) - 1;

        // Ranges are merged (no overlaps) and sorted by start address.
        while ($low <= $high) {
            $mid = ($low + $high) >> 1;

            if (strcmp($packed, $ranges[$mid][0]) < 0) {
                $high = $mid - 1;
            } elseif (strcmp($packed, $ranges[$mid][1]) > 0) {
                $low = $mid + 1;
            } else {
                return $ranges[$mid][2];
            }
        }

        return null;
    }

    /**
     * @return array<string, array{count: int, synced_at: int|null, error: string|null}>
     */
    public function status(): array
    {
        $status = [];

        foreach (array_keys($this->feeds()) as $name) {
            try {
                $meta = (array) CacheStore::store()->get(CacheStore::key('feed-meta:'.$name), []);
            } catch (Throwable) {
                $meta = [];
            }

            $status[$name] = $meta + ['count' => 0, 'synced_at' => null, 'error' => null];
        }

        return $status;
    }

    /**
     * Extract IPs and CIDR ranges from a feed body. Understands plain lists
     * (one entry per line, "#" or ";" comments, extra columns ignored), JSON
     * lines such as Spamhaus DROP ({"cidr": ...}) and JSON arrays.
     *
     * @return array<int, string>
     */
    public function parse(string $body): array
    {
        $entries = [];
        $trimmed = ltrim($body);

        if (str_starts_with($trimmed, '[') || (str_starts_with($trimmed, '{') && ! str_contains(trim($trimmed), "\n"))) {
            $decoded = json_decode($trimmed, true);
            $lines = ! is_array($decoded) ? [] : ($decoded['data'] ?? (array_is_list($decoded) ? $decoded : [$decoded]));
        } else {
            $lines = preg_split('/\r\n|\r|\n/', $body) ?: [];
        }

        foreach ($lines as $line) {
            if (is_string($line) && str_starts_with(ltrim($line), '{')) {
                $line = json_decode($line, true);
            }

            $value = is_array($line)
                ? ($line['cidr'] ?? $line['ip'] ?? $line['ipAddress'] ?? $line['network'] ?? null)
                : preg_split('/[\s;,#]+/', trim((string) preg_replace('/^\s*[#;].*$/', '', (string) $line)))[0] ?? null;

            $value = is_string($value) ? trim($value) : '';

            if ($value !== '' && ! str_contains($value, '*') && IpMatcher::isValidRule($value)) {
                $entries[] = $value;
            }
        }

        return array_values(array_unique($entries));
    }

    protected function download(array $feed): string
    {
        $response = Http::timeout((int) config('firewall.guards.threat_intel.timeout', 30))
            ->withHeaders(array_filter((array) ($feed['headers'] ?? []), fn ($v) => $v !== null && $v !== ''))
            ->withUserAgent('Shieldwall-Firewall/1.0 (+https://github.com/m-umer-farooq/laravel-firewall)')
            ->get($feed['url'], (array) ($feed['query'] ?? []));

        if (! $response->successful()) {
            throw new RuntimeException('HTTP '.$response->status());
        }

        return $response->body();
    }

    protected function index(): ?array
    {
        try {
            $store = CacheStore::store();
            $version = $store->get(CacheStore::key('feeds:version'));

            if ($version === null) {
                return null;
            }

            if (static::$memo !== null && static::$memo['version'] === $version) {
                return static::$memo;
            }

            return static::$memo = $store->get(CacheStore::key('feeds:index'));
        } catch (Throwable) {
            return null;
        }
    }

    public static function flushMemo(): void
    {
        static::$memo = null;
    }

    /**
     * First and last address of a CIDR range, packed.
     *
     * @return array{0: string, 1: string}|null
     */
    public static function range(string $cidr): ?array
    {
        [$address, $bits] = explode('/', $cidr, 2) + [1 => ''];
        $packed = @inet_pton($address);

        if ($packed === false || ! ctype_digit($bits)) {
            return null;
        }

        $bits = (int) $bits;
        $length = strlen($packed) * 8;

        if ($bits > $length) {
            return null;
        }

        $first = '';
        $last = '';

        for ($i = 0; $i < strlen($packed); $i++) {
            $maskBits = max(0, min(8, $bits - $i * 8));
            $mask = $maskBits === 0 ? 0 : (0xFF << (8 - $maskBits)) & 0xFF;
            $byte = ord($packed[$i]);

            $first .= chr($byte & $mask);
            $last .= chr(($byte & $mask) | (~$mask & 0xFF));
        }

        return [$first, $last];
    }

    /**
     * Sort ranges by start and merge overlapping or adjacent ones.
     */
    protected static function merge(array $ranges): array
    {
        usort($ranges, fn ($a, $b) => strcmp($a[0], $b[0]));

        $merged = [];

        foreach ($ranges as $range) {
            $last = count($merged) - 1;

            if ($last >= 0 && strcmp($range[0], $merged[$last][1]) <= 0) {
                if (strcmp($range[1], $merged[$last][1]) > 0) {
                    $merged[$last][1] = $range[1];
                }

                continue;
            }

            $merged[] = $range;
        }

        return $merged;
    }
}
