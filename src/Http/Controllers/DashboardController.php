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

        $stats = [
            'events_24h' => FirewallLog::query()->where('created_at', '>=', $since24h)->count(),
            'blocked_24h' => FirewallLog::query()->where('created_at', '>=', $since24h)->where('blocked', true)->count(),
            'blacklisted' => FirewallIp::query()->blacklist()->active()->count(),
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

        // Events per day for the last 14 days, zero-filled.
        $raw = FirewallLog::query()
            ->where('created_at', '>=', now()->subDays(13)->startOfDay())
            ->selectRaw('DATE(created_at) as day, COUNT(*) as total')
            ->groupBy('day')
            ->pluck('total', 'day');

        $daily = collect(range(13, 0))->mapWithKeys(function ($ago) use ($raw) {
            $day = Carbon::today()->subDays($ago)->toDateString();

            return [$day => (int) ($raw[$day] ?? 0)];
        });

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
            'guards' => $guards,
            'recent' => FirewallLog::query()->latest('id')->limit(10)->get(),
        ]);
    }
}
