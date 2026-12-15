<?php

namespace Shieldwall\Firewall\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\Support\Facades\DB;
use Shieldwall\Firewall\Firewall;
use Shieldwall\Firewall\Models\FirewallIp;
use Shieldwall\Firewall\Models\FirewallLog;
use Shieldwall\Firewall\Support\IpMatcher;
use Shieldwall\Firewall\Support\Metrics;
use Shieldwall\Firewall\Support\ThreatFeeds;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

/**
 * Prometheus text exposition format (version 0.0.4).
 */
class MetricsController extends Controller
{
    public function __invoke(Request $request, Firewall $firewall, ThreatFeeds $feeds): Response
    {
        if (! $this->authorized($request)) {
            abort(404);
        }

        $settings = $firewall->settings();
        $lines = [];

        $metric = function (string $name, string $type, string $help, array $samples) use (&$lines) {
            $lines[] = "# HELP {$name} {$help}";
            $lines[] = "# TYPE {$name} {$type}";

            foreach ($samples as [$labels, $value]) {
                $labelText = $labels === [] ? '' : '{'.implode(',', array_map(
                    fn ($k, $v) => $k.'="'.str_replace(['\\', '"', "\n"], ['\\\\', '\\"', '\\n'], (string) $v).'"',
                    array_keys($labels),
                    $labels,
                )).'}';

                $lines[] = $name.$labelText.' '.$value;
            }
        };

        $metric('firewall_up', 'gauge', 'Whether the firewall is enabled (1) and blocking (mode label).', [
            [['mode' => (string) $settings->get('mode', 'block')], $settings->enabled('enabled') ? 1 : 0],
        ]);

        $samples = [];
        foreach (Metrics::counters() as $type => $counts) {
            $samples[] = [['type' => $type, 'action' => 'blocked'], $counts['blocked']];
            $samples[] = [['type' => $type, 'action' => 'logged'], $counts['allowed']];
        }
        $metric('firewall_events_total', 'counter', 'Firewall events since the cache was last cleared.', $samples);

        try {
            $recent = FirewallLog::query()
                ->where('created_at', '>=', now()->subDay())
                ->select('type', DB::raw('count(*) as aggregate'))
                ->groupBy('type')
                ->pluck('aggregate', 'type');

            $metric('firewall_events_last_24h', 'gauge', 'Logged events in the last 24 hours, by type.',
                $recent->map(fn ($count, $type) => [['type' => $type], (int) $count])->values()->all());

            $rules = FirewallIp::query()->active()
                ->select('type', 'source', DB::raw('count(*) as aggregate'))
                ->groupBy('type', 'source')
                ->get();

            $metric('firewall_ip_rules', 'gauge', 'Active IP rules, by list and source.',
                $rules->map(fn ($r) => [['list' => $r->type, 'source' => $r->source], (int) $r->aggregate])->all());
        } catch (Throwable) {
            // Tables missing: still serve the counters.
        }

        $metric('firewall_threat_feed_entries', 'gauge', 'Entries loaded from each threat intelligence feed.',
            collect($feeds->status())->map(fn ($s, $feed) => [['feed' => $feed], (int) ($s['count'] ?? 0)])->values()->all());

        return response(implode("\n", $lines)."\n", 200, ['Content-Type' => 'text/plain; version=0.0.4; charset=utf-8']);
    }

    protected function authorized(Request $request): bool
    {
        $token = (string) config('firewall.metrics.token', '');

        if ($token !== '' && hash_equals($token, (string) $request->bearerToken())) {
            return true;
        }

        $ips = (array) config('firewall.metrics.allowed_ips', []);

        return $ips !== [] && IpMatcher::matchesAny((string) $request->ip(), $ips);
    }
}
