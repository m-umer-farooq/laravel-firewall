<?php

namespace Shieldwall\Firewall\Support;

use Illuminate\Support\Arr;
use Shieldwall\Firewall\Models\FirewallSetting;
use Throwable;

/**
 * Runtime settings: config/firewall.php defaults merged with the values
 * saved from the dashboard (firewall_settings table).
 */
class Settings
{
    /**
     * Keys that can be changed from the dashboard and how they are cast.
     *
     * bool | string | list | in:a,b | int:min,max
     */
    public const SCHEMA = [
        'enabled' => 'bool',
        'mode' => 'in:block,monitor',

        'guards.sqli.enabled' => 'bool',
        'guards.xss.enabled' => 'bool',
        'guards.lfi.enabled' => 'bool',
        'guards.rce.enabled' => 'bool',
        'guards.php.enabled' => 'bool',

        'guards.bots.enabled' => 'bool',
        'guards.bots.block_empty' => 'bool',
        'guards.bots.patterns' => 'list',

        'guards.url.enabled' => 'bool',
        'guards.url.patterns' => 'list',

        'guards.country.enabled' => 'bool',
        'guards.country.header' => 'string',
        'guards.country.mode' => 'in:allow,deny',
        'guards.country.countries' => 'list',

        'guards.rate_limit.enabled' => 'bool',
        'guards.rate_limit.max_requests' => 'int:1,1000000',
        'guards.rate_limit.per_seconds' => 'int:1,86400',
        'guards.rate_limit.rules' => 'list',

        'guards.csrf.enabled' => 'bool',
        'guards.csrf.log_token_mismatch' => 'bool',
        'guards.csrf.except' => 'list',
        'guards.csrf.allowed_origins' => 'list',

        'guards.scan.enabled' => 'bool',
        'guards.scan.max_not_found' => 'int:1,100000',
        'guards.scan.per_seconds' => 'int:1,86400',

        'guards.login.enabled' => 'bool',
        'guards.login.max_attempts' => 'int:1,1000',
        'guards.login.decay_minutes' => 'int:1,10080',

        'auto_block.enabled' => 'bool',
        'auto_block.attempts' => 'int:1,1000',
        'auto_block.frequency' => 'int:1,86400',
        'auto_block.duration' => 'int:0,525600',
        'auto_block.permanent_after' => 'int:0,100',

        'inputs.except' => 'list',
        'inputs.scan_headers' => 'bool',
        'inputs.scan_cookies' => 'bool',
        'skip_paths' => 'list',

        'log.enabled' => 'bool',
        'log.blacklisted_requests' => 'bool',
        'log.retention_days' => 'int:1,3650',

        'notifications.enabled' => 'bool',
        'notifications.mail' => 'list',
        'notifications.webhook_url' => 'string',
        'notifications.on_ip_blocked' => 'bool',
        'notifications.on_attack' => 'bool',
        'notifications.throttle_minutes' => 'int:0,1440',

        'admin.allowed_ips' => 'list',

        'response.status' => 'int:400,599',
        'response.message' => 'string',
    ];

    protected ?array $resolved = null;

    public function all(): array
    {
        if ($this->resolved !== null) {
            return $this->resolved;
        }

        $settings = config('firewall', []);

        foreach ($this->overrides() as $key => $value) {
            if (array_key_exists($key, self::SCHEMA)) {
                Arr::set($settings, $key, $value);
            }
        }

        return $this->resolved = $settings;
    }

    public function get(string $key, mixed $default = null): mixed
    {
        return Arr::get($this->all(), $key, $default);
    }

    public function enabled(string $key): bool
    {
        return (bool) $this->get($key, false);
    }

    /**
     * Values saved from the dashboard, keyed by dotted setting name.
     */
    public function overrides(): array
    {
        try {
            return CacheStore::store()->rememberForever(CacheStore::key('settings'), function () {
                return FirewallSetting::query()->get()
                    ->mapWithKeys(fn (FirewallSetting $s) => [$s->key => $s->value])
                    ->all();
            });
        } catch (Throwable) {
            // Tables not migrated yet, DB down, etc. Fall back to config so
            // the firewall never takes the application down with it.
            return [];
        }
    }

    /**
     * Persist dashboard values. Unknown keys are ignored.
     */
    public function save(array $values): void
    {
        foreach ($values as $key => $value) {
            if (! array_key_exists($key, self::SCHEMA)) {
                continue;
            }

            $value = $this->cast(self::SCHEMA[$key], $value);

            // Only store real overrides so config changes keep flowing through.
            if ($value == config('firewall.'.$key)) {
                FirewallSetting::query()->where('key', $key)->delete();

                continue;
            }

            FirewallSetting::query()->updateOrCreate(['key' => $key], ['value' => $value]);
        }

        $this->flush();
    }

    /**
     * Drop every dashboard override and fall back to config/firewall.php.
     */
    public function reset(): void
    {
        FirewallSetting::query()->delete();

        $this->flush();
    }

    public function flush(): void
    {
        $this->resolved = null;

        try {
            CacheStore::store()->forget(CacheStore::key('settings'));
        } catch (Throwable) {
            //
        }
    }

    public function cast(string $type, mixed $value): mixed
    {
        [$kind, $args] = array_pad(explode(':', $type, 2), 2, null);

        return match ($kind) {
            'bool' => filter_var($value, FILTER_VALIDATE_BOOLEAN),
            'int' => (int) $value,
            'list' => self::toList($value),
            default => is_string($value) ? trim($value) : $value,
        };
    }

    /**
     * Turn a textarea / comma separated string / array into a clean list.
     */
    public static function toList(mixed $value): array
    {
        if (is_string($value)) {
            $value = preg_split('/[\r\n,]+/', $value) ?: [];
        }

        return array_values(array_unique(array_filter(
            array_map(fn ($v) => trim((string) $v), (array) $value),
            fn ($v) => $v !== '',
        )));
    }
}
