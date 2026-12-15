<?php

namespace Shieldwall\Firewall\Support;

use Illuminate\Support\Carbon;
use InvalidArgumentException;
use Shieldwall\Firewall\Models\FirewallIp;

/**
 * Moves IP rules and dashboard settings between environments
 * (staging -> production, or a backup before an experiment).
 */
class RuleTransfer
{
    public const FORMAT = 'shieldwall-firewall';

    public function __construct(protected IpRules $ips, protected Settings $settings) {}

    public function export(bool $withSettings = true): array
    {
        $data = [
            'format' => self::FORMAT,
            'version' => 1,
            'exported_at' => Carbon::now()->toIso8601String(),
            'ips' => FirewallIp::query()->active()->orderBy('type')->orderBy('id')->get()
                ->map(fn (FirewallIp $r) => [
                    'ip' => $r->ip,
                    'type' => $r->type,
                    'reason' => $r->reason,
                    'source' => $r->source,
                    'expires_at' => $r->expires_at?->toIso8601String(),
                ])->all(),
        ];

        if ($withSettings) {
            $data['settings'] = $this->settings->overrides();
        }

        return $data;
    }

    /**
     * @return array{ips: int, settings: int, invalid: array<int, string>}
     */
    public function import(array $data, bool $replace = false, bool $withSettings = true): array
    {
        if (($data['format'] ?? null) !== self::FORMAT) {
            throw new InvalidArgumentException('not a firewall export (missing "format": "'.self::FORMAT.'").');
        }

        if ($replace) {
            FirewallIp::query()->delete();
        }

        $imported = 0;
        $invalid = [];

        foreach ((array) ($data['ips'] ?? []) as $rule) {
            $ip = trim((string) ($rule['ip'] ?? ''));
            $type = $rule['type'] ?? null;

            if (! IpMatcher::isValidRule($ip) || ! in_array($type, [FirewallIp::WHITELIST, FirewallIp::BLACKLIST], true)) {
                $invalid[] = $ip !== '' ? $ip : '(empty)';

                continue;
            }

            $expires = ! empty($rule['expires_at']) ? Carbon::parse($rule['expires_at']) : null;

            if ($expires?->isPast()) {
                continue;
            }

            FirewallIp::query()->updateOrCreate(['ip' => $ip, 'type' => $type], [
                'reason' => isset($rule['reason']) ? mb_substr((string) $rule['reason'], 0, 250) : null,
                'source' => 'import',
                'expires_at' => $expires,
            ]);

            $imported++;
        }

        $this->ips->flush();

        $settings = 0;

        if ($withSettings && is_array($data['settings'] ?? null)) {
            $known = array_intersect_key($data['settings'], Settings::SCHEMA);
            $this->settings->save($known);
            $settings = count($known);
        }

        return ['ips' => $imported, 'settings' => $settings, 'invalid' => $invalid];
    }
}
