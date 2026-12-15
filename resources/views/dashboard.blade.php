@extends('firewall::layout')

@section('title', 'Overview')

@section('content')
    @php
        $enabled = $settings->enabled('enabled');
        $monitor = $settings->get('mode') === 'monitor';

        // Every protection shown on the page, with its on/off state.
        $protections = collect($guards)->map(fn ($g) => ['label' => $g['label'], 'enabled' => $g['enabled']])
            ->push(['label' => 'Intrusion detection (404 scans)', 'enabled' => $settings->enabled('guards.scan.enabled')])
            ->push(['label' => 'Auto-block repeat offenders', 'enabled' => $settings->enabled('auto_block.enabled')])
            ->push(['label' => 'Security notifications', 'enabled' => $settings->enabled('notifications.enabled')])
            ->push(['label' => 'Admin IP allowlist', 'enabled' => app(\Shieldwall\Firewall\Support\AdminAccess::class)->isRestricted()]);
        $onCount = $protections->where('enabled', true)->count();
        $off = $protections->where('enabled', false);

        $delta = function (int $now, int $before) {
            if ($now === $before) return ['flat', 'No change', null];
            if ($before === 0) return ['up', 'New', 'arrow-up'];
            $pct = (int) round(($now - $before) / $before * 100);
            return [$pct > 0 ? 'up' : 'down', abs($pct).'%', $pct > 0 ? 'arrow-up' : 'arrow-down'];
        };
        $blockRate = $stats['events_24h'] > 0 ? (int) round($stats['blocked_24h'] / $stats['events_24h'] * 100) : null;

        // Chart scale: round the top of the axis to a "nice" number.
        $peak = max(1, $daily->max());
        $step = max(1, (int) ceil($peak / 4));
        $magnitude = 10 ** max(0, strlen((string) $step) - 1);
        $step = (int) (ceil($step / $magnitude) * $magnitude);
        $axisMax = $step * 4;

        $typeTotal = max(1, $byType->sum());
        $topTypes = $byType->take(7);
        $otherTypes = $byType->slice(7)->sum();
        $topMax = max(1, $topIps->max('total') ?? 1);
    @endphp

    <div class="page-head">
        <div>
            <h1>Overview</h1>
            <p>Threats detected and blocked by the firewall.</p>
        </div>
        <div class="actions">
            <a class="btn" href="{{ route('firewall.logs.index') }}">@include('firewall::partials.icon', ['name' => 'activity', 'size' => 16]) View all events</a>
            <a class="btn btn-primary" href="{{ route('firewall.settings') }}">@include('firewall::partials.icon', ['name' => 'sliders', 'size' => 16]) Configure</a>
        </div>
    </div>

    <section class="card hero" aria-label="Protection status">
        <div @class(['hero-icon', 'warn' => $enabled && $monitor, 'off' => ! $enabled])>
            @include('firewall::partials.icon', ['name' => ! $enabled ? 'shield-off' : ($monitor ? 'eye' : 'shield'), 'size' => 28, 'stroke' => 2])
        </div>
        <div class="hero-body">
            @if (! $enabled)
                <h2>The firewall is disabled</h2>
                <p>Requests are not being inspected. Turn it on in <a href="{{ route('firewall.settings') }}">Settings</a>.</p>
            @elseif ($monitor)
                <h2>Monitor mode: attacks are logged, not blocked</h2>
                <p>Use it to tune rules on a live site. Blacklisted IPs are still blocked. <a href="{{ route('firewall.settings') }}#general">Switch to block mode</a></p>
            @else
                <h2>Your application is protected</h2>
                <p>{{ number_format($stats['blocked_24h']) }} malicious {{ \Illuminate\Support\Str::plural('request', $stats['blocked_24h']) }} blocked in the last 24 hours.</p>
            @endif
            @if ($off->isNotEmpty())
                <div class="chips" aria-label="Protections that are off">
                    @foreach ($off->take(6) as $item)
                        <span class="chip"><span class="dot"></span>{{ $item['label'] }} off</span>
                    @endforeach
                    @if ($off->count() > 6)<span class="chip">+{{ $off->count() - 6 }} more</span>@endif
                </div>
            @endif
        </div>
        <div class="coverage">
            <div class="row"><span>Protection coverage</span><strong>{{ $onCount }} / {{ $protections->count() }}</strong></div>
            <div class="meter" role="img" aria-label="{{ $onCount }} of {{ $protections->count() }} protections on"><span style="width: {{ round($onCount / max(1, $protections->count()) * 100) }}%"></span></div>
            <details class="more mt">
                <summary>Show all protections</summary>
                <div class="guard-list">
                    @foreach ($protections as $item)
                        <div @class(['guard', 'on' => $item['enabled']])>
                            <span @class(['dot', 'on' => $item['enabled']])></span>
                            <span>{{ $item['label'] }}</span>
                            <span class="state">{{ $item['enabled'] ? 'On' : 'Off' }}</span>
                        </div>
                    @endforeach
                </div>
            </details>
        </div>
    </section>

    <div class="grid grid-4 mt">
        @php [$dir, $text, $icon] = $delta($stats['events_24h'], $stats['events_prev_24h']); @endphp
        <div class="card stat">
            <div class="stat-top"><span class="stat-label">Events · 24h</span><span class="stat-icon tone-accent">@include('firewall::partials.icon', ['name' => 'bolt', 'size' => 17])</span></div>
            <div class="stat-value">{{ number_format($stats['events_24h']) }}</div>
            <div class="stat-sub"><span class="delta {{ $dir }}">@if ($icon)@include('firewall::partials.icon', ['name' => $icon, 'size' => 12, 'stroke' => 2.4])@endif{{ $text }}</span> vs previous 24h</div>
        </div>
        @php [$dir, $text, $icon] = $delta($stats['blocked_24h'], $stats['blocked_prev_24h']); @endphp
        <div class="card stat">
            <div class="stat-top"><span class="stat-label">Blocked · 24h</span><span class="stat-icon tone-danger">@include('firewall::partials.icon', ['name' => 'ban', 'size' => 17])</span></div>
            <div class="stat-value">{{ number_format($stats['blocked_24h']) }}</div>
            <div class="stat-sub">{{ $blockRate === null ? 'No events yet' : $blockRate.'% of events blocked' }}</div>
        </div>
        <div class="card stat">
            <div class="stat-top"><span class="stat-label">Blacklisted IPs</span><span class="stat-icon tone-violet">@include('firewall::partials.icon', ['name' => 'lock', 'size' => 17])</span></div>
            <div class="stat-value">{{ number_format($stats['blacklisted']) }}</div>
            <div class="stat-sub">{{ number_format($stats['blacklisted_auto']) }} auto-blocked · <a href="{{ route('firewall.ips.index', ['type' => 'blacklist']) }}">Manage</a></div>
        </div>
        <div class="card stat">
            <div class="stat-top"><span class="stat-label">Whitelisted IPs</span><span class="stat-icon tone-ok">@include('firewall::partials.icon', ['name' => 'check-circle', 'size' => 17])</span></div>
            <div class="stat-value">{{ number_format($stats['whitelisted']) }}</div>
            <div class="stat-sub">Bypass every check · <a href="{{ route('firewall.ips.index', ['type' => 'whitelist']) }}">Manage</a></div>
        </div>
    </div>

    <div class="grid grid-3-1 stretch mt">
        <div class="card chart-card">
            <div class="card-head">
                <div>
                    <h2>Events, last 14 days</h2>
                    <span class="sub">{{ number_format($daily->sum()) }} total</span>
                </div>
                <div class="legend" aria-hidden="true">
                    <span><i style="background: var(--chart-blocked)"></i>Blocked</span>
                    <span><i style="background: var(--chart-logged)"></i>Logged only</span>
                </div>
            </div>
            <div class="chart" role="img" aria-label="Daily firewall events for the last 14 days, peak {{ $daily->max() }} per day">
                <div class="chart-y" aria-hidden="true">
                    @foreach ([4, 3, 2, 1, 0] as $i)<span>{{ number_format($step * $i) }}</span>@endforeach
                </div>
                <div class="chart-plot">
                    @foreach ($daily as $day => $count)
                        @php
                            $blocked = $dailyBlocked[$day] ?? 0;
                            $logged = max(0, $count - $blocked);
                            $date = \Illuminate\Support\Carbon::parse($day);
                        @endphp
                        <div @class(['col', 'today' => $date->isToday()]) tabindex="0">
                            <span class="tip"><strong>{{ $date->format('D, M j') }}</strong><br>{{ number_format($blocked) }} blocked · {{ number_format($logged) }} logged</span>
                            @if ($count === 0)
                                <div class="stack zero"></div>
                            @else
                                <div class="stack" style="height: {{ max(2, round($count / $axisMax * 100, 2)) }}%">
                                    @if ($logged)<div class="seg-logged" style="flex: {{ $logged }}"></div>@endif
                                    @if ($blocked)<div class="seg-blocked" style="flex: {{ $blocked }}"></div>@endif
                                </div>
                            @endif
                            <span class="lbl">{{ $date->isToday() ? 'Today' : $date->format('j') }}</span>
                        </div>
                    @endforeach
                </div>
            </div>
        </div>

        <div class="card">
            <div class="card-head">
                <h2>Threats by type</h2>
                <span class="sub">7 days</span>
            </div>
            @if ($byType->isEmpty())
                <div class="empty">
                    @include('firewall::partials.icon', ['name' => 'shield', 'size' => 28])
                    <strong>All quiet</strong>
                    No events in the last 7 days.
                </div>
            @else
                <div class="breakdown">
                    @foreach ($topTypes as $type => $total)
                        <div class="item">
                            <div class="row">
                                <a href="{{ route('firewall.logs.index', ['type' => $type]) }}" class="muted">{{ \Shieldwall\Firewall\Support\Labels::type($type) }}</a>
                                <span><b>{{ number_format($total) }}</b><span class="pct">{{ round($total / $typeTotal * 100) }}%</span></span>
                            </div>
                            <div class="track"><div class="fill fill-{{ \Shieldwall\Firewall\Support\Labels::tone($type) }}" style="width: {{ max(2, round($total / $topTypes->first() * 100)) }}%"></div></div>
                        </div>
                    @endforeach
                    @if ($otherTypes > 0)
                        <div class="item">
                            <div class="row"><span class="muted">Other ({{ $byType->count() - 7 }} types)</span><span><b>{{ number_format($otherTypes) }}</b><span class="pct">{{ round($otherTypes / $typeTotal * 100) }}%</span></span></div>
                            <div class="track"><div class="fill fill-neutral" style="width: {{ max(2, round($otherTypes / $topTypes->first() * 100)) }}%"></div></div>
                        </div>
                    @endif
                </div>
            @endif
        </div>
    </div>

    <div class="grid grid-2 mt">
        <div class="card card-flush">
            <div class="card-head">
                <h2>Top offending IPs</h2>
                <span class="sub">7 days</span>
            </div>
            <div class="table-wrap">
                <table>
                    <thead><tr><th>IP</th><th>Events</th><th>Last seen</th><th>Status</th></tr></thead>
                    <tbody>
                    @forelse ($topIps as $row)
                        <tr>
                            <td>
                                <a class="ip-cell" href="{{ route('firewall.logs.index', ['ip' => $row->ip]) }}">
                                    <span class="avatar">@include('firewall::partials.icon', ['name' => 'globe', 'size' => 14])</span>
                                    <span class="mono">{{ $row->ip }}</span>
                                </a>
                            </td>
                            <td>
                                <div class="mini-bar">
                                    <div class="track"><div class="fill {{ $row->is_blocked ? 'fill-danger' : '' }}" style="width: {{ max(4, round($row->total / $topMax * 100)) }}%"></div></div>
                                    <span class="nowrap">{{ number_format($row->total) }}</span>
                                </div>
                            </td>
                            <td class="muted nowrap">{{ \Illuminate\Support\Carbon::parse($row->last_seen)->diffForHumans(short: true) }}</td>
                            <td>
                                @if ($row->is_blocked)
                                    <span class="badge badge-danger">Blocked</span>
                                @else
                                    <span class="badge badge-neutral">Allowed</span>
                                @endif
                            </td>
                        </tr>
                    @empty
                        <tr><td colspan="4" class="empty">@include('firewall::partials.icon', ['name' => 'globe', 'size' => 28])<strong>No offenders</strong>Nothing to report this week.</td></tr>
                    @endforelse
                    </tbody>
                </table>
            </div>
        </div>

        <div class="card card-flush">
            <div class="card-head">
                <h2>Recent events</h2>
                <a class="link-arrow" href="{{ route('firewall.logs.index') }}">All events @include('firewall::partials.icon', ['name' => 'arrow-right', 'size' => 14])</a>
            </div>
            @if ($recent->isEmpty())
                <div class="empty">@include('firewall::partials.icon', ['name' => 'inbox', 'size' => 28])<strong>No events recorded yet</strong>That's a good thing.</div>
            @else
                <ul class="feed" style="margin-top: 14px">
                    @foreach ($recent as $log)
                        <li>
                            <span class="ficon tone-{{ \Shieldwall\Firewall\Support\Labels::tone($log->type) }}" title="{{ \Shieldwall\Firewall\Support\Labels::type($log->type) }}">@include('firewall::partials.icon', ['name' => $log->blocked ? 'ban' : 'eye', 'size' => 16])</span>
                            <div style="min-width: 0">
                                <a class="title" href="{{ route('firewall.logs.show', $log->id) }}" title="{{ $log->description }}">{{ $log->description ?: \Shieldwall\Firewall\Support\Labels::type($log->type) }}</a>
                                <div class="meta"><span>{{ \Shieldwall\Firewall\Support\Labels::type($log->type) }}</span> · <span class="mono">{{ $log->ip }}</span> · <span class="mono">{{ $log->method }}</span> {{ '/'.ltrim(parse_url($log->url, PHP_URL_PATH) ?? '', '/') }}</div>
                            </div>
                            <span class="when" title="{{ $log->created_at }}">{{ $log->created_at?->diffForHumans(short: true) }}</span>
                        </li>
                    @endforeach
                </ul>
            @endif
        </div>
    </div>
@endsection
