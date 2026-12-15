@extends('firewall::layout')

@section('title', 'IP rules')

@section('content')
    @php $isBlacklist = $type === 'blacklist'; @endphp

    <div class="page-head">
        <div>
            <h1>IP rules</h1>
            <p>Whitelisted IPs bypass every check. Blacklisted IPs are always blocked. Your IP is <code>{{ $currentIp }}</code>.</p>
        </div>
        <div class="actions">
            <a class="btn" href="{{ route('firewall.ips.export') }}">@include('firewall::partials.icon', ['name' => 'download', 'size' => 16]) Export rules &amp; settings</a>
            <form class="import-form" method="POST" action="{{ route('firewall.ips.import') }}" enctype="multipart/form-data">
                @csrf
                <input type="file" name="file" accept="application/json,.json" required aria-label="Rules file">
                <button class="btn btn-sm" type="submit">@include('firewall::partials.icon', ['name' => 'upload', 'size' => 14]) Import</button>
            </form>
        </div>
    </div>

    <div class="grid grid-3-1">
        <div class="card card-flush">
            <nav class="tabs">
                <a href="{{ route('firewall.ips.index', ['type' => 'blacklist']) }}" @class(['active' => $isBlacklist])>Blacklist <span class="count">{{ $counts['blacklist'] }}</span></a>
                <a href="{{ route('firewall.ips.index', ['type' => 'whitelist']) }}" @class(['active' => ! $isBlacklist])>Whitelist <span class="count">{{ $counts['whitelist'] }}</span></a>
            </nav>
            <form method="GET" class="filters">
                <input type="hidden" name="type" value="{{ $type }}">
                <label class="field">
                    <span class="field-label">Search</span>
                    <input type="text" name="q" value="{{ $search }}" placeholder="IP or reason">
                </label>
                <div class="actions"><button class="btn" type="submit">@include('firewall::partials.icon', ['name' => 'search', 'size' => 15]) Search</button></div>
            </form>
            <div class="table-wrap">
                <table>
                    <thead><tr><th>IP / range</th><th>Reason</th><th>Source</th>@if ($isBlacklist)<th>Hits</th>@endif<th>Expires</th><th></th></tr></thead>
                    <tbody>
                    @foreach ($static as $ip)
                        <tr>
                            <td class="mono">{{ $ip }}</td>
                            <td class="muted">Defined in config / .env</td>
                            <td><span class="badge badge-neutral">config</span></td>
                            @if ($isBlacklist)<td class="faint">—</td>@endif
                            <td class="muted">Never</td>
                            <td></td>
                        </tr>
                    @endforeach
                    @forelse ($rules as $rule)
                        <tr @if ($rule->isExpired()) style="opacity:.55" @endif>
                            <td class="mono nowrap">{{ $rule->ip }}</td>
                            <td class="truncate" style="max-width: 200px" title="{{ $rule->reason }}">{{ $rule->reason ?: '—' }}</td>
                            <td><span @class(['badge', 'badge-violet' => $rule->source === 'auto', 'badge-neutral' => $rule->source !== 'auto'])>{{ $rule->source }}</span></td>
                            @if ($isBlacklist)<td>{{ number_format($rule->hits) }}</td>@endif
                            <td class="muted nowrap">
                                @if ($rule->expires_at === null) Never
                                @elseif ($rule->isExpired()) Expired
                                @else <span title="{{ $rule->expires_at }}">in {{ $rule->expires_at->diffForHumans(syntax: \Carbon\CarbonInterface::DIFF_ABSOLUTE, short: true) }}</span>
                                @endif
                            </td>
                            <td class="nowrap" style="text-align:right">
                                <form class="inline" method="POST" action="{{ route('firewall.ips.destroy', $rule->id) }}" onsubmit="return confirm('Remove {{ $rule->ip }} from the {{ $type }}?')">
                                    @csrf @method('DELETE')
                                    <button class="btn-link" type="submit">Remove</button>
                                </form>
                            </td>
                        </tr>
                    @empty
                        @if ($static === [])
                            <tr><td colspan="6" class="empty">@include('firewall::partials.icon', ['name' => $isBlacklist ? 'ban' : 'check-circle', 'size' => 28])<strong>No {{ $type }} rules{{ $search !== '' ? ' match your search' : ' yet' }}</strong>Add one with the form on the right.</td></tr>
                        @endif
                    @endforelse
                    </tbody>
                </table>
            </div>
            @include('firewall::partials.pager', ['paginator' => $rules])
        </div>

        <div>
            <form class="card" method="POST" action="{{ route('firewall.ips.store') }}">
                @csrf
                <h2>Add a rule</h2>
                <label class="field">
                    <span class="field-label">IP, CIDR range or wildcard</span>
                    <input type="text" name="ip" value="{{ old('ip') }}" placeholder="203.0.113.7 · 10.0.0.0/8 · 192.168.1.*" required>
                </label>
                <label class="field mt">
                    <span class="field-label">List</span>
                    <select name="type">
                        <option value="blacklist" @selected(old('type', $type) === 'blacklist')>Blacklist: always block</option>
                        <option value="whitelist" @selected(old('type', $type) === 'whitelist')>Whitelist: never block</option>
                    </select>
                </label>
                <label class="field mt">
                    <span class="field-label">Duration</span>
                    <select name="minutes">
                        <option value="">Permanent</option>
                        <option value="60" @selected(old('minutes') === '60')>1 hour</option>
                        <option value="1440" @selected(old('minutes') === '1440')>24 hours</option>
                        <option value="10080" @selected(old('minutes') === '10080')>7 days</option>
                        <option value="43200" @selected(old('minutes') === '43200')>30 days</option>
                    </select>
                </label>
                <label class="field mt">
                    <span class="field-label">Reason <span class="faint">(optional)</span></span>
                    <input type="text" name="reason" value="{{ old('reason') }}" maxlength="255" placeholder="e.g. Office network">
                </label>
                <div class="actions mt">
                    <button class="btn btn-primary" type="submit">@include('firewall::partials.icon', ['name' => 'plus', 'size' => 15]) Add rule</button>
                </div>
            </form>

            <form class="card" method="POST" action="{{ route('firewall.ips.store') }}">
                @csrf
                <h2>Never lock yourself out</h2>
                <p class="muted" style="margin-top:0">Whitelist your current IP so the firewall never blocks you.</p>
                <input type="hidden" name="ip" value="{{ $currentIp }}">
                <input type="hidden" name="type" value="whitelist">
                <input type="hidden" name="reason" value="Added from dashboard (admin)">
                <button class="btn" type="submit">@include('firewall::partials.icon', ['name' => 'check-circle', 'size' => 15]) Whitelist {{ $currentIp }}</button>
            </form>
        </div>
    </div>
@endsection
