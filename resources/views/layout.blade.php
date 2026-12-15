<!DOCTYPE html>
<html lang="{{ str_replace('_', '-', app()->getLocale()) }}">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <title>@yield('title', 'Dashboard') · Firewall</title>
    @php $fwNonce = \Illuminate\Support\Facades\Vite::cspNonce(); @endphp
    {{-- Apply a saved light/dark choice before first paint to avoid a flash. --}}
    <script @if ($fwNonce) nonce="{{ $fwNonce }}" @endif>
        try { var t = localStorage.getItem('firewall-theme'); if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t; } catch (e) {}
    </script>
    @include('firewall::partials.styles')
</head>
<body>
@php
    $fwSettings = app(\Shieldwall\Firewall\Support\Settings::class);
    $fwEnabled = $fwSettings->enabled('enabled');
    $fwMonitor = $fwSettings->get('mode') === 'monitor';
    $fwNav = [
        ['firewall.dashboard', 'firewall.dashboard', 'Overview', 'gauge'],
        ['firewall.logs.index', 'firewall.logs.*', 'Events', 'activity'],
        ['firewall.ips.index', 'firewall.ips.*', 'IP rules', 'ban'],
        ['firewall.settings', 'firewall.settings*', 'Settings', 'sliders'],
    ];
@endphp
<div class="shell">
    <aside class="sidebar">
        <a href="{{ route('firewall.dashboard') }}" class="brand">
            <span class="brand-mark">@include('firewall::partials.icon', ['name' => 'shield', 'size' => 19, 'stroke' => 2])</span>
            <span>Shieldwall<small>Web application firewall</small></span>
        </a>

        <nav class="nav" aria-label="Firewall">
            <div class="nav-label">Monitor &amp; manage</div>
            @foreach ($fwNav as [$route, $pattern, $label, $icon])
                <a href="{{ route($route) }}" @class(['active' => request()->routeIs($pattern)]) @if (request()->routeIs($pattern)) aria-current="page" @endif>
                    @include('firewall::partials.icon', ['name' => $icon])
                    <span>{{ $label }}</span>
                </a>
            @endforeach
        </nav>

        <div class="sidebar-foot">
            <div class="status-card">
                <div class="row">
                    <span @class(['pill', 'pill-ok' => $fwEnabled && ! $fwMonitor, 'pill-warn' => $fwEnabled && $fwMonitor, 'pill-off' => ! $fwEnabled])>
                        <span class="dot"></span>
                        {{ ! $fwEnabled ? 'Disabled' : ($fwMonitor ? 'Monitor only' : 'Protecting') }}
                    </span>
                </div>
                <p>{{ ! $fwEnabled ? 'Requests are not inspected.' : ($fwMonitor ? 'Attacks are logged, not blocked.' : 'Malicious requests are blocked.') }}</p>
            </div>
            <div class="theme-switch" role="group" aria-label="Colour theme">
                <button type="button" data-theme-choice="system" title="Use system theme" aria-label="System theme">@include('firewall::partials.icon', ['name' => 'monitor', 'size' => 15])</button>
                <button type="button" data-theme-choice="light" title="Light theme" aria-label="Light theme">@include('firewall::partials.icon', ['name' => 'sun', 'size' => 15])</button>
                <button type="button" data-theme-choice="dark" title="Dark theme" aria-label="Dark theme">@include('firewall::partials.icon', ['name' => 'moon', 'size' => 15])</button>
            </div>
        </div>
    </aside>

    <div class="content">
        <main class="container">
            @if (session('firewall.status'))
                <div class="flash flash-ok" role="status">@include('firewall::partials.icon', ['name' => 'check-circle'])<span>{{ session('firewall.status') }}</span></div>
            @endif
            @if (session('firewall.error'))
                <div class="flash flash-err" role="alert">@include('firewall::partials.icon', ['name' => 'alert'])<span>{{ session('firewall.error') }}</span></div>
            @endif
            @if ($errors->any())
                <div class="flash flash-err" role="alert">
                    @include('firewall::partials.icon', ['name' => 'alert'])
                    <div>
                        <strong>Please fix the following:</strong>
                        <ul>@foreach ($errors->all() as $error)<li>{{ $error }}</li>@endforeach</ul>
                    </div>
                </div>
            @endif

            @yield('content')
        </main>

        <footer class="footer container">Shieldwall Firewall · {{ now()->toDayDateTimeString() }}</footer>
    </div>
</div>

<script @if ($fwNonce) nonce="{{ $fwNonce }}" @endif>
    (function () {
        var root = document.documentElement;
        var buttons = document.querySelectorAll('[data-theme-choice]');
        function current() { return root.dataset.theme || 'system'; }
        function sync() { buttons.forEach(function (b) { b.setAttribute('aria-pressed', String(b.dataset.themeChoice === current())); }); }
        buttons.forEach(function (b) {
            b.addEventListener('click', function () {
                var choice = b.dataset.themeChoice;
                try {
                    if (choice === 'system') { delete root.dataset.theme; localStorage.removeItem('firewall-theme'); }
                    else { root.dataset.theme = choice; localStorage.setItem('firewall-theme', choice); }
                } catch (e) {}
                sync();
            });
        });
        sync();
    })();
</script>
@stack('firewall-scripts')
</body>
</html>
