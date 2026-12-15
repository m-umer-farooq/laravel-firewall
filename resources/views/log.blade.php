@extends('firewall::layout')

@section('title', 'Event #'.$log->id)

@section('content')
    <div class="page-head">
        <div>
            <a class="eyebrow" href="{{ route('firewall.logs.index') }}">@include('firewall::partials.icon', ['name' => 'arrow-left', 'size' => 14]) Events</a>
            <h1>Event #{{ $log->id }}</h1>
            <p>{{ $log->description }}</p>
        </div>
        <div class="actions">
            @if ($isBlocked)
                <span class="badge badge-danger">{{ $log->ip }} is blacklisted</span>
            @else
                <form class="actions" method="POST" action="{{ route('firewall.logs.block', $log->id) }}">
                    @csrf
                    <select name="minutes" aria-label="Block duration" style="width:auto">
                        <option value="60">for 1 hour</option>
                        <option value="1440">for 24 hours</option>
                        <option value="10080">for 7 days</option>
                        <option value="">permanently</option>
                    </select>
                    <button class="btn btn-danger" type="submit">Block {{ $log->ip }}</button>
                </form>
            @endif
        </div>
    </div>

    <div class="grid grid-3-1">
        <div class="card">
            <h2>Request</h2>
            <dl class="kv">
                <dt>Type</dt><dd>@include('firewall::partials.type-badge', ['type' => $log->type])</dd>
                <dt>Action</dt><dd>{!! $log->blocked ? '<span class="badge badge-danger">Blocked</span>' : '<span class="badge badge-warn">Logged only</span>' !!}</dd>
                <dt>Time</dt><dd>{{ $log->created_at }} <span class="faint">({{ $log->created_at?->diffForHumans() }})</span></dd>
                <dt>IP</dt><dd class="mono">{{ $log->ip }} @if ($log->country)<span class="faint">· {{ $log->country }}</span>@endif</dd>
                <dt>Method</dt><dd class="mono">{{ $log->method }}</dd>
                <dt>URL</dt><dd class="mono">{{ $log->url }}</dd>
                <dt>User agent</dt><dd>{{ $log->user_agent ?: '—' }}</dd>
                <dt>User ID</dt><dd>{{ $log->user_id ?? 'Guest' }}</dd>
                <dt>Field</dt><dd class="mono">{{ $log->field ?? '—' }}</dd>
            </dl>
            @if ($log->payload !== null)
                <h2 class="mt">Matched payload</h2>
                <pre class="payload">{{ $log->payload }}</pre>
            @endif
        </div>

        <div class="card card-flush">
            <div class="card-head"><h2>Other events from this IP</h2></div>
            <div class="table-wrap">
                <table>
                    <tbody>
                    @forelse ($related as $item)
                        <tr>
                            <td>@include('firewall::partials.type-badge', ['type' => $item->type])</td>
                            <td class="muted"><a href="{{ route('firewall.logs.show', $item->id) }}">{{ $item->created_at?->diffForHumans() }}</a></td>
                        </tr>
                    @empty
                        <tr><td class="empty">@include('firewall::partials.icon', ['name' => 'inbox', 'size' => 28])<strong>No other events</strong>This IP has not triggered anything else.</td></tr>
                    @endforelse
                    </tbody>
                </table>
            </div>
        </div>
    </div>
@endsection
