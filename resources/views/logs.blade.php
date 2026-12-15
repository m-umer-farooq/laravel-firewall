@extends('firewall::layout')

@section('title', 'Events')

@section('content')
    <div class="page-head">
        <div>
            <h1>Events</h1>
            <p>Every request the firewall flagged, newest first.</p>
        </div>
        <div class="actions">
            <a class="btn" href="{{ route('firewall.logs.export', array_filter($filters, fn ($v) => $v !== '')) }}">@include('firewall::partials.icon', ['name' => 'download', 'size' => 16]) Export CSV</a>
            <form class="inline" method="POST" action="{{ route('firewall.logs.clear') }}" onsubmit="return confirm('Delete log entries older than the retention period?')">
                @csrf @method('DELETE')
                <input type="hidden" name="scope" value="expired">
                <button class="btn" type="submit">Prune old</button>
            </form>
            <form class="inline" method="POST" action="{{ route('firewall.logs.clear') }}" onsubmit="return confirm('Delete ALL firewall events? This cannot be undone.')">
                @csrf @method('DELETE')
                <input type="hidden" name="scope" value="all">
                <button class="btn btn-danger" type="submit">@include('firewall::partials.icon', ['name' => 'trash', 'size' => 16]) Clear all</button>
            </form>
        </div>
    </div>

    <div class="card card-flush">
        <form method="GET" action="{{ route('firewall.logs.index') }}" class="filters">
            <label class="field">
                <span class="field-label">IP address</span>
                <input type="text" name="ip" value="{{ $filters['ip'] }}" placeholder="e.g. 203.0.113.7">
            </label>
            <label class="field">
                <span class="field-label">Type</span>
                <select name="type">
                    <option value="">All types</option>
                    @foreach ($types as $type)
                        <option value="{{ $type }}" @selected($filters['type'] === $type)>{{ \Shieldwall\Firewall\Support\Labels::type($type) }}</option>
                    @endforeach
                </select>
            </label>
            <label class="field">
                <span class="field-label">Action</span>
                <select name="blocked">
                    <option value="">Any</option>
                    <option value="1" @selected($filters['blocked'] === '1')>Blocked</option>
                    <option value="0" @selected($filters['blocked'] === '0')>Logged only</option>
                </select>
            </label>
            <div class="actions">
                <button class="btn btn-primary" type="submit">@include('firewall::partials.icon', ['name' => 'filter', 'size' => 15]) Filter</button>
                @if (array_filter($filters, fn ($v) => $v !== ''))
                    <a class="btn" href="{{ route('firewall.logs.index') }}">Reset</a>
                @endif
            </div>
        </form>

        @include('firewall::partials.log-table', ['logs' => $logs])
        @include('firewall::partials.pager', ['paginator' => $logs])
    </div>
@endsection
