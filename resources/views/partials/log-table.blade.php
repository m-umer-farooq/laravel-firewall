<div class="table-wrap">
    <table>
        <thead>
        <tr>
            <th>Time</th>
            <th>Type</th>
            <th>IP</th>
            <th>Request</th>
            <th>Detail</th>
            <th>Action</th>
        </tr>
        </thead>
        <tbody>
        @forelse ($logs as $log)
            <tr>
                <td class="muted nowrap" title="{{ $log->created_at }}">{{ $log->created_at?->diffForHumans(short: true) }}</td>
                <td>@include('firewall::partials.type-badge', ['type' => $log->type])</td>
                <td><a class="mono" href="{{ route('firewall.logs.index', ['ip' => $log->ip]) }}">{{ $log->ip }}</a>@if ($log->country) <span class="faint">{{ $log->country }}</span>@endif</td>
                <td class="truncate" title="{{ $log->method }} {{ $log->url }}"><span class="mono">{{ $log->method }}</span> {{ \Illuminate\Support\Str::after($log->url, '://') }}</td>
                <td class="truncate" title="{{ $log->description }}"><a href="{{ route('firewall.logs.show', $log->id) }}">{{ $log->description }}</a></td>
                <td>
                    @if ($log->blocked)
                        <span class="badge badge-danger">Blocked</span>
                    @else
                        <span class="badge badge-warn">Logged</span>
                    @endif
                </td>
            </tr>
        @empty
            <tr><td colspan="6" class="empty">No events recorded yet. That's a good thing.</td></tr>
        @endforelse
        </tbody>
    </table>
</div>
