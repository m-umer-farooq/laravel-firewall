<?php

namespace Shieldwall\Firewall\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\View\View;
use Shieldwall\Firewall\Firewall;
use Shieldwall\Firewall\Models\FirewallLog;
use Shieldwall\Firewall\Support\IpMatcher;

class LogController extends Controller
{
    public function index(Request $request, Firewall $firewall): View
    {
        $filters = [
            'ip' => trim((string) $request->query('ip', '')),
            'type' => (string) $request->query('type', ''),
            'blocked' => (string) $request->query('blocked', ''),
        ];

        $logs = FirewallLog::query()
            ->when($filters['ip'] !== '', fn ($q) => $q->where('ip', 'like', $filters['ip'].'%'))
            ->when($filters['type'] !== '', fn ($q) => $q->where('type', $filters['type']))
            ->when($filters['blocked'] !== '', fn ($q) => $q->where('blocked', $filters['blocked'] === '1'))
            ->latest('id')
            ->paginate(25)
            ->withQueryString();

        return view('firewall::logs', [
            'logs' => $logs,
            'filters' => $filters,
            'types' => FirewallLog::query()->distinct()->orderBy('type')->pluck('type'),
            'ips' => $firewall->ips(),
        ]);
    }

    public function show(int $id, Firewall $firewall): View
    {
        $log = FirewallLog::query()->findOrFail($id);

        return view('firewall::log', [
            'log' => $log,
            'isBlocked' => $firewall->ips()->isBlacklisted($log->ip),
            'related' => FirewallLog::query()->where('ip', $log->ip)->whereKeyNot($log->id)->latest('id')->limit(10)->get(),
        ]);
    }

    public function block(int $id, Request $request, Firewall $firewall): RedirectResponse
    {
        $log = FirewallLog::query()->findOrFail($id);
        $minutes = $request->integer('minutes') ?: null;

        if (IpMatcher::matches((string) $request->ip(), $log->ip)) {
            return back()->with('firewall.error', 'You cannot block your own IP address.');
        }

        $firewall->block($log->ip, "Blocked from log #{$log->id} ({$log->type})", $minutes);

        return back()->with('firewall.status', "{$log->ip} has been blacklisted.");
    }

    public function clear(Request $request): RedirectResponse
    {
        $request->validate(['scope' => ['required', 'in:all,expired']]);

        if ($request->input('scope') === 'all') {
            $count = FirewallLog::query()->delete();
        } else {
            $count = (new FirewallLog)->prunable()->delete();
        }

        return redirect()->route('firewall.logs.index')->with('firewall.status', "Deleted {$count} log entries.");
    }
}
