<?php

namespace Shieldwall\Firewall\Http\Controllers;

use Illuminate\Routing\Controller;
use Illuminate\Support\Carbon;
use Illuminate\View\View;
use Shieldwall\Firewall\Firewall;
use Shieldwall\Firewall\Models\FirewallIp;
use Shieldwall\Firewall\Models\FirewallLog;

class DashboardController extends Controller
{
    public function index(Firewall $firewall): View
    {
        $settings = $firewall->settings();
        $since24h = now()->subDay();
        $since7d = now()->subDays(7);

        $since48h = now()->subDays(2);

        $stats = [
            'events_24h' => FirewallLog::query()->where('created_at', '>=', $since24h)->count(),
            'blocked_24h' => FirewallLog::query()->where('created_at', '>=', $since24h)->where('blocked', true)->count(),
            'events_prev_24h' => FirewallLog::query()->where('created_at', '>=', $since48h)->where('created_at', '<', $since24h)->count(),
            'blocked_prev_24h' => FirewallLog::query()->where('created_at', '>=', $since48h)->where('created_at', '<', $since24h)->where('blocked', true)->count(),
            'blacklisted' => FirewallIp::query()->blacklist()->active()->count(),
            'blacklisted_auto' => FirewallIp::query()->blacklist()->active()->where('source', 'auto')->count(),
            'whitelisted' => FirewallIp::query()->whitelist()->active()->count(),
        ];

        $byType = FirewallLog::query()
            ->where('created_at', '>=', $since7d)
            ->selectRaw('type, COUNT(*) as total')
            ->groupBy('type')
            ->orderByDesc('total')
            ->pluck('total', 'type');

        $topIps = FirewallLog::query()
            ->where('created_at', '>=', $since7d)
            ->selectRaw('ip, COUNT(*) as total, MAX(created_at) as last_seen')
            ->groupBy('ip')
            ->orderByDesc('total')
            ->limit(8)
            ->get()
            ->map(function ($row) use ($firewall) {
                $row->is_blocked = $firewall->ips()->isBlacklisted($row->ip);

                return $row;
            });

        // Events per day for the last 14 days, zero-filled, split into
        // blocked and logged-only requests.
        $raw = FirewallLog::query()
            ->where('created_at', '>=', now()->subDays(13)->startOfDay())
            ->selectRaw('DATE(created_at) as day, COUNT(*) as total, SUM(CASE WHEN blocked THEN 1 ELSE 0 END) as blocked_total')
            ->groupBy('day')
            ->get()
            ->keyBy('day');

        $days = collect(range(13, 0))->map(fn ($ago) => Carbon::today()->subDays($ago)->toDateString());

        $daily = $days->mapWithKeys(fn ($day) => [$day => (int) ($raw[$day]->total ?? 0)]);
        $dailyBlocked = $days->mapWithKeys(fn ($day) => [$day => (int) ($raw[$day]->blocked_total ?? 0)]);

        $guards = collect($firewall->guards())->map(fn ($guard) => [
            'key' => $guard->key(),
            'label' => $guard->label(),
            'enabled' => (bool) $settings->get('guards.'.$guard->key().'.enabled', true),
        ])->push([
            'key' => 'login',
            'label' => 'Brute force (failed logins)',
            'enabled' => $settings->enabled('guards.login.enabled'),
        ]);

        return view('firewall::dashboard', [
            'settings' => $settings,
            'stats' => $stats,
            'byType' => $byType,
            'topIps' => $topIps,
            'daily' => $daily,
            'dailyBlocked' => $dailyBlocked,
            'guards' => $guards,
            'recent' => FirewallLog::query()->latest('id')->limit(10)->get(),
        ]);
    }
}
