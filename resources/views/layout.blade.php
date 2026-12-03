<!DOCTYPE html>
<html lang="{{ str_replace('_', '-', app()->getLocale()) }}">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <title>@yield('title', 'Dashboard') · Firewall</title>
    @include('firewall::partials.styles')
</head>
<body>
@php
    $fwSettings = app(\Shieldwall\Firewall\Support\Settings::class);
    $fwEnabled = $fwSettings->enabled('enabled');
    $fwMonitor = $fwSettings->get('mode') === 'monitor';
@endphp
<header class="topbar">
    <div class="topbar-inner">
        <a href="{{ route('firewall.dashboard') }}" class="brand">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>
            <span>Firewall</span>
        </a>
        <nav class="nav">
            <a href="{{ route('firewall.dashboard') }}" @class(['active' => request()->routeIs('firewall.dashboard')])>Overview</a>
            <a href="{{ route('firewall.logs.index') }}" @class(['active' => request()->routeIs('firewall.logs.*')])>Events</a>
            <a href="{{ route('firewall.ips.index') }}" @class(['active' => request()->routeIs('firewall.ips.*')])>IP rules</a>
            <a href="{{ route('firewall.settings') }}" @class(['active' => request()->routeIs('firewall.settings*')])>Settings</a>
        </nav>
        <span @class(['pill', 'pill-ok' => $fwEnabled && ! $fwMonitor, 'pill-warn' => $fwEnabled && $fwMonitor, 'pill-off' => ! $fwEnabled])>
            <span class="dot"></span>
            {{ ! $fwEnabled ? 'Disabled' : ($fwMonitor ? 'Monitor only' : 'Protecting') }}
        </span>
    </div>
</header>

<main class="container">
    @if (session('firewall.status'))
        <div class="flash flash-ok" role="status">{{ session('firewall.status') }}</div>
    @endif
    @if (session('firewall.error'))
        <div class="flash flash-err" role="alert">{{ session('firewall.error') }}</div>
    @endif
    @if ($errors->any())
        <div class="flash flash-err" role="alert">
            <strong>Please fix the following:</strong>
            <ul>@foreach ($errors->all() as $error)<li>{{ $error }}</li>@endforeach</ul>
        </div>
    @endif

    @yield('content')
</main>

<footer class="footer container">Shieldwall Firewall · {{ now()->toDayDateTimeString() }}</footer>
</body>
</html>
