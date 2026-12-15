<?php

namespace Shieldwall\Firewall\Support;

use Illuminate\Http\Client\PendingRequest;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use RuntimeException;
use Shieldwall\Firewall\Models\FirewallIp;

/**
 * Pushes the blacklist to Cloudflare IP Access Rules, so banned IPs are
 * stopped at the edge before they reach your server.
 *
 * Only rules whose notes start with the configured prefix are managed, so
 * rules you created by hand in Cloudflare are never touched.
 */
class Cloudflare
{
    public function configured(): bool
    {
        return (bool) config('firewall.cloudflare.enabled')
            && (string) config('firewall.cloudflare.api_token') !== ''
            && ((string) config('firewall.cloudflare.zone_id') !== '' || (string) config('firewall.cloudflare.account_id') !== '');
    }

    /**
     * Reconcile Cloudflare with the active blacklist.
     *
     * @return array{created: int, deleted: int, unchanged: int, skipped: array<int, string>}
     */
    public function sync(): array
    {
        $this->ensureConfigured();

        $desired = [];
        $skipped = [];

        FirewallIp::query()->blacklist()->active()->orderBy('id')->each(function (FirewallIp $rule) use (&$desired, &$skipped) {
            if ($target = self::target($rule->ip)) {
                $desired[$target['value']] = $target + ['notes' => $this->notes($rule->reason)];
            } else {
                $skipped[] = $rule->ip;
            }
        });

        foreach ((array) config('firewall.blacklist', []) as $ip) {
            if ($target = self::target((string) $ip)) {
                $desired[$target['value']] ??= $target + ['notes' => $this->notes('config')];
            }
        }

        $existing = $this->managedRules();
        $created = $deleted = $unchanged = 0;

        foreach ($existing as $value => $id) {
            if (! isset($desired[$value])) {
                $this->client()->delete($this->endpoint().'/'.$id)->throw();
                $deleted++;
            }
        }

        foreach ($desired as $value => $target) {
            if (isset($existing[$value])) {
                $unchanged++;

                continue;
            }

            $this->create($target);
            $created++;
        }

        return compact('created', 'deleted', 'unchanged', 'skipped');
    }

    /**
     * Push a single new block (used right after an IP is blacklisted).
     */
    public function push(string $ip, ?string $reason = null): bool
    {
        $this->ensureConfigured();

        if (! $target = self::target($ip)) {
            return false;
        }

        $response = $this->client()->post($this->endpoint(), $this->body($target + ['notes' => $this->notes($reason)]));

        // "Duplicate" errors mean the rule is already there.
        if ($response->failed() && ! str_contains(strtolower($response->body()), 'duplicate')) {
            $response->throw();
        }

        return true;
    }

    /**
     * Convert a firewall rule to a Cloudflare access rule target. Cloudflare
     * accepts single IPs and ranges of /16 or /24 (IPv4) and /32, /48 or /64
     * (IPv6). Wildcards are converted where they map onto those ranges.
     *
     * @return array{target: string, value: string}|null
     */
    public static function target(string $rule): ?array
    {
        $rule = trim($rule);

        if (filter_var($rule, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return ['target' => 'ip', 'value' => $rule];
        }

        if (filter_var($rule, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return ['target' => 'ip6', 'value' => strtolower($rule)];
        }

        if (preg_match('/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\*$/', $rule, $m)) {
            $rule = "{$m[1]}.{$m[2]}.{$m[3]}.0/24";
        } elseif (preg_match('/^(\d{1,3})\.(\d{1,3})\.\*\.\*$/', $rule, $m)) {
            $rule = "{$m[1]}.{$m[2]}.0.0/16";
        }

        if (! str_contains($rule, '/') || ! IpMatcher::isValidRule($rule)) {
            return null;
        }

        [$address, $bits] = explode('/', $rule, 2);
        $v6 = str_contains($address, ':');

        if ((! $v6 && $bits === '32') || ($v6 && $bits === '128')) {
            return ['target' => $v6 ? 'ip6' : 'ip', 'value' => $v6 ? strtolower($address) : $address];
        }

        if (! in_array((int) $bits, $v6 ? [32, 48, 64] : [16, 24], true)) {
            return null;
        }

        // Normalize to the network address, as Cloudflare requires.
        $range = ThreatFeeds::range($rule);

        return ['target' => 'ip_range', 'value' => inet_ntop($range[0]).'/'.$bits];
    }

    /**
     * @return array<string, string> value => rule id, for rules we manage
     */
    protected function managedRules(): array
    {
        $rules = [];
        $prefix = $this->prefix();

        for ($page = 1; $page <= 500; $page++) {
            $response = $this->client()->get($this->endpoint(), ['page' => $page, 'per_page' => 100])->throw();

            foreach ((array) $response->json('result', []) as $rule) {
                if (str_starts_with((string) ($rule['notes'] ?? ''), $prefix)) {
                    $rules[(string) ($rule['configuration']['value'] ?? '')] = (string) $rule['id'];
                }
            }

            if ($page >= (int) $response->json('result_info.total_pages', 1)) {
                break;
            }
        }

        return $rules;
    }

    protected function create(array $target): void
    {
        $this->client()->post($this->endpoint(), $this->body($target))->throw();
    }

    protected function body(array $target): array
    {
        return [
            'mode' => (string) config('firewall.cloudflare.mode', 'block'),
            'configuration' => ['target' => $target['target'], 'value' => $target['value']],
            'notes' => $target['notes'],
        ];
    }

    protected function notes(?string $reason): string
    {
        return Str::limit($this->prefix().' '.($reason ?: 'blocked'), 400, '');
    }

    protected function prefix(): string
    {
        return '['.(string) config('firewall.cloudflare.notes_prefix', 'shieldwall').']';
    }

    protected function endpoint(): string
    {
        $zone = (string) config('firewall.cloudflare.zone_id');

        $scope = $zone !== ''
            ? 'zones/'.$zone
            : 'accounts/'.config('firewall.cloudflare.account_id');

        return 'https://api.cloudflare.com/client/v4/'.$scope.'/firewall/access_rules/rules';
    }

    protected function client(): PendingRequest
    {
        return Http::withToken((string) config('firewall.cloudflare.api_token'))->acceptJson()->timeout(15);
    }

    protected function ensureConfigured(): void
    {
        if (! $this->configured()) {
            throw new RuntimeException('Cloudflare sync is not configured. Set FIREWALL_CLOUDFLARE_ENABLED, FIREWALL_CLOUDFLARE_TOKEN and FIREWALL_CLOUDFLARE_ZONE_ID (or _ACCOUNT_ID).');
        }
    }
}
