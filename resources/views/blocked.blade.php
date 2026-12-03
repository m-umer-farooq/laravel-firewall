<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <title>{{ $status === 429 ? 'Too many requests' : 'Access denied' }}</title>
    <style>
        :root { --bg: #f6f7f9; --card: #fff; --text: #16191f; --muted: #5d6573; --border: #e3e6eb; --accent: #b42318; color-scheme: light; }
        @media (prefers-color-scheme: dark) { :root { --bg: #0f1115; --card: #171a21; --text: #e7e9ee; --muted: #a3aab6; --border: #2a2f3a; --accent: #f97066; color-scheme: dark; } }
        * { box-sizing: border-box; }
        body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 16px; background: var(--bg); color: var(--text); font: 15px/1.6 ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
        main { max-width: 460px; width: 100%; background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 36px 32px; text-align: center; }
        svg { color: var(--accent); }
        h1 { font-size: 22px; margin: 12px 0 8px; }
        p { color: var(--muted); margin: 0 0 20px; }
        dl { display: grid; grid-template-columns: auto 1fr; gap: 4px 12px; text-align: left; font-size: 13px; background: var(--bg); border-radius: 8px; padding: 12px 16px; margin: 0; }
        dt { color: var(--muted); }
        dd { margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; word-break: break-all; }
    </style>
</head>
<body>
<main>
    <svg width="44" height="44" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m15 9-6 6"/><path d="m9 9 6 6"/></svg>
    <h1>{{ $status === 429 ? 'Too many requests' : 'Access denied' }}</h1>
    <p>{{ $message }}</p>
    <dl>
        <dt>Status</dt><dd>{{ $status }}</dd>
        <dt>Your IP</dt><dd>{{ $ip }}</dd>
        @if ($reference)
            <dt>Reference</dt><dd>{{ $reference }}</dd>
        @endif
    </dl>
</main>
</body>
</html>
