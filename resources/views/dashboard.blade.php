@extends('firewall::layout')

@section('title', 'Overview')

@section('content')
    <div class="page-head">
        <div>
            <h1>Overview</h1>
            <p>Threats detected and blocked by the firewall.</p>
        </div>
        <div class="actions">
            <a class="btn" href="{{ route('firewall.logs.index') }}">View all events</a>
            <a class="btn btn-primary" href="{{ route('firewall.settings') }}">Configure</a>
        </div>
    </div>

    @if (! $settings->enabled('enabled'))
        <div class="banner"><strong>The firewall is disabled.</strong> Requests are not being inspected. Turn it on in <a href="{{ route('firewall.settings') }}">Settings</a>.</div>
    @elseif ($settings->get('mode') === 'monitor')
        <div class="banner"><strong>Monitor mode.</strong> Attacks are logged but not blocked. Blacklisted IPs are still blocked.</div>
    @endif

    <div class="grid grid-4">
        <div class="card">
            <div class="stat-label">Events · 24h</div>
            <div class="stat-value">{{ number_format($stats['events_24h']) }}</div>
            <div class="stat-sub">All logged violations</div>
        </div>
        <div class="card">
            <div class="stat-label">Blocked · 24h</div>
            <div class="stat-value">{{ number_format($stats['blocked_24h']) }}</div>
            <div class="stat-sub">Requests stopped</div>
        </div>
        <div class="card">
            <div class="stat-label">Blacklisted IPs</div>
            <div class="stat-value">{{ number_format($stats['blacklisted']) }}</div>
            <div class="stat-sub"><a href="{{ route('firewall.ips.index', ['type' => 'blacklist']) }}">Manage blacklist</a></div>
        </div>
        <div class="card">
            <div class="stat-label">Whitelisted IPs</div>
            <div class="stat-value">{{ number_format($stats['whitelisted']) }}</div>
            <div class="stat-sub"><a href="{{ route('firewall.ips.index', ['type' => 'whitelist']) }}">Manage whitelist</a></div>
        </div>
    </div>

    <div class="grid grid-3-1 mt">
        <div class="card">
            <div class="card-head">
                <h2>Events, last 14 days</h2>
                <span class="faint">{{ number_format($daily->sum()) }} total</span>
            </div>
            @php $max = max(1, $daily->max()); @endphp
            <div class="chart" role="img" aria-label="Daily firewall events for the last 14 days">
                @foreach ($daily as $day => $count)
                    <div class="col" title="{{ \Illuminate\Support\Carbon::parse($day)->format('M j') }}: {{ $count }} events">
                        <div @class(['bar', 'zero' => $count === 0]) style="height: {{ $count ? max(3, round($count / $max * 100)) : 2 }}%"></div>
                        <span class="lbl">{{ \Illuminate\Support\Carbon::parse($day)->format('j') }}</span>
                    </div>
                @endforeach
            </div>
        </div>

        <div class="card">
            <div class="card-head"><h2>By type · 7 days</h2></div>
            @php $typeMax = max(1, $byType->max() ?? 1); @endphp
            @forelse ($byType as $type => $total)
                <div class="hbar">
                    <span>@include('firewall::partials.type-badge', ['type' => $type])</span>
                    <div class="track"><div class="fill" style="width: {{ round($total / $typeMax * 100) }}%"></div></div>
                    <span class="n">{{ number_format($total) }}</span>
                </div>
            @empty
                <p class="muted">No events in the last 7 days.</p>
            @endforelse
        </div>
    </div>

    <div class="grid grid-2 mt">
        <div class="card card-flush">
            <div class="card-head"><h2>Top offending IPs · 7 days</h2></div>
            <div class="table-wrap">
                <table>
                    <thead><tr><th>IP</th><th>Events</th><th>Last seen</th><th>Status</th></tr></thead>
                    <tbody>
                    @forelse ($topIps as $row)
                        <tr>
                            <td><a class="mono" href="{{ route('firewall.logs.index', ['ip' => $row->ip]) }}">{{ $row->ip }}</a></td>
                            <td>{{ number_format($row->total) }}</td>
                            <td class="muted">{{ \Illuminate\Support\Carbon::parse($row->last_seen)->diffForHumans() }}</td>
                            <td>
                                @if ($row->is_blocked)
                                    <span class="badge badge-danger">Blocked</span>
                                @else
                                    <span class="badge badge-neutral">Allowed</span>
                                @endif
                            </td>
                        </tr>
                    @empty
                        <tr><td colspan="4" class="empty">Nothing to report.</td></tr>
                    @endforelse
                    </tbody>
                </table>
            </div>
        </div>

        <div class="card">
            <div class="card-head">
                <h2>Protection</h2>
                <a href="{{ route('firewall.settings') }}">Change</a>
            </div>
            <div class="guard-list">
                @foreach ($guards as $guard)
                    <div class="guard">
                        <span>{{ $guard['label'] }}</span>
                        @if ($guard['enabled'])
                            <span class="badge badge-ok">On</span>
                        @else
                            <span class="badge badge-neutral">Off</span>
                        @endif
                    </div>
                @endforeach
                @foreach ([
                    ['Intrusion detection (404 scans)', 'guards.scan.enabled'],
                    ['Security notifications', 'notifications.enabled'],
                ] as [$label, $key])
                    <div class="guard">
                        <span>{{ $label }}</span>
                        <span class="badge {{ $settings->enabled($key) ? 'badge-ok' : 'badge-neutral' }}">{{ $settings->enabled($key) ? 'On' : 'Off' }}</span>
                    </div>
                @endforeach
                <div class="guard">
                    <span>Admin IP allowlist</span>
                    <span class="badge {{ app(\Shieldwall\Firewall\Support\AdminAccess::class)->isRestricted() ? 'badge-ok' : 'badge-neutral' }}">{{ app(\Shieldwall\Firewall\Support\AdminAccess::class)->isRestricted() ? 'On' : 'Off' }}</span>
                </div>
                <div class="guard">
                    <span>Auto-block repeat offenders</span>
                    @if ($settings->enabled('auto_block.enabled'))
                        <span class="badge badge-ok">On</span>
                    @else
                        <span class="badge badge-neutral">Off</span>
                    @endif
                </div>
            </div>
        </div>
    </div>

    <div class="card card-flush mt">
        <div class="card-head">
            <h2>Recent events</h2>
            <a href="{{ route('firewall.logs.index') }}">All events</a>
        </div>
        @include('firewall::partials.log-table', ['logs' => $recent])
    </div>
@endsection
