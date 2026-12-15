<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <title>Checking your browser…</title>
    <style>
        :root { color-scheme: light dark; }
        body { margin: 0; min-height: 100vh; display: grid; place-items: center; font: 16px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; background: #f6f7f9; color: #1f2933; }
        @media (prefers-color-scheme: dark) { body { background: #111418; color: #e4e7eb; } .card { background: #1a1f26 !important; border-color: #2a313b !important; } }
        .card { max-width: 420px; margin: 24px; padding: 32px; background: #fff; border: 1px solid #e4e7eb; border-radius: 12px; text-align: center; }
        h1 { font-size: 1.25rem; margin: 0 0 8px; }
        p { margin: 0 0 16px; color: #7b8794; }
        .bar { height: 6px; border-radius: 3px; background: rgba(123,135,148,.2); overflow: hidden; }
        .bar span { display: block; height: 100%; width: 30%; background: #2563eb; animation: slide 1.2s ease-in-out infinite; }
        @keyframes slide { 0% { margin-left: -30%; } 100% { margin-left: 100%; } }
        noscript p { color: #c81e1e; }
    </style>
</head>
<body>
<div class="card">
    <h1>Checking your browser</h1>
    <p id="status">This only takes a moment. You'll be redirected automatically.</p>
    <div class="bar" aria-hidden="true"><span></span></div>
    <noscript><p>Please enable JavaScript to continue.</p></noscript>
    <form id="fw-challenge" method="POST" action="{{ $action }}">
        <input type="hidden" name="nonce" value="{{ $challenge['nonce'] }}">
        <input type="hidden" name="difficulty" value="{{ $challenge['difficulty'] }}">
        <input type="hidden" name="expires" value="{{ $challenge['expires'] }}">
        <input type="hidden" name="signature" value="{{ $challenge['signature'] }}">
        <input type="hidden" name="redirect" value="{{ $redirect }}">
        <input type="hidden" name="counter" value="">
    </form>
</div>
<script>
(async function () {
    var form = document.getElementById('fw-challenge');
    var nonce = form.nonce.value, difficulty = parseInt(form.difficulty.value, 10);
    var enc = new TextEncoder();

    function zeroBits(buf) {
        var bytes = new Uint8Array(buf), bits = 0;
        for (var i = 0; i < bytes.length; i++) {
            if (bytes[i] === 0) { bits += 8; continue; }
            return bits + Math.clz32(bytes[i]) - 24;
        }
        return bits;
    }

    if (!window.crypto || !crypto.subtle) {
        document.getElementById('status').textContent = 'Your browser is not supported. Please use a modern browser over HTTPS.';
        return;
    }

    for (var counter = 0; ; counter++) {
        var hash = await crypto.subtle.digest('SHA-256', enc.encode(nonce + counter));
        if (zeroBits(hash) >= difficulty) {
            form.counter.value = counter;
            form.submit();
            return;
        }
    }
})();
</script>
</body>
</html>
