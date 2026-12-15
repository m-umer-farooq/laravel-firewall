<?php

namespace Shieldwall\Firewall\Http\Controllers;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\View\View;
use Shieldwall\Firewall\Firewall;
use Shieldwall\Firewall\Models\FirewallLog;
use Shieldwall\Firewall\Support\IpMatcher;
use Symfony\Component\HttpFoundation\StreamedResponse;

class LogController extends Controller
{
    public function index(Request $request, Firewall $firewall): View
    {
        $filters = $this->filters($request);

        $logs = $this->filtered($filters)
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

    /**
     * Download the (filtered) event log as CSV.
     */
    public function export(Request $request): StreamedResponse
    {
        $query = $this->filtered($this->filters($request));
        $columns = ['id', 'created_at', 'ip', 'country', 'type', 'blocked', 'method', 'url', 'field', 'payload', 'description', 'user_agent', 'user_id'];

        return response()->streamDownload(function () use ($query, $columns) {
            $out = fopen('php://output', 'w');
            fputcsv($out, $columns, ',', '"', '\\');

            $query->lazyByIdDesc(1000, 'id')->each(function (FirewallLog $log) use ($out, $columns) {
                fputcsv($out, array_map(function ($column) use ($log) {
                    $value = $column === 'created_at' ? $log->created_at?->toIso8601String() : $log->{$column};
                    $value = is_bool($value) ? (int) $value : (string) $value;

                    // Stop spreadsheet apps from evaluating attacker-controlled formulas.
                    return preg_match('/^[=+\-@\t\r]/', $value) ? "'".$value : $value;
                }, $columns), ',', '"', '\\');
            });

            fclose($out);
        }, 'firewall-events-'.now()->format('Y-m-d-His').'.csv', ['Content-Type' => 'text/csv; charset=utf-8']);
    }

    protected function filters(Request $request): array
    {
        return [
            'ip' => trim((string) $request->query('ip', '')),
            'type' => (string) $request->query('type', ''),
            'blocked' => (string) $request->query('blocked', ''),
        ];
    }

    protected function filtered(array $filters): Builder
    {
        return FirewallLog::query()
            ->when($filters['ip'] !== '', fn ($q) => $q->where('ip', 'like', $filters['ip'].'%'))
            ->when($filters['type'] !== '', fn ($q) => $q->where('type', $filters['type']))
            ->when($filters['blocked'] !== '', fn ($q) => $q->where('blocked', $filters['blocked'] === '1'));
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
