@extends('firewall::layout')

@section('title', 'Settings')

@section('content')
    @php $common = ['settings' => $settings, 'overridden' => $overridden]; @endphp

    <div class="page-head">
        <div>
            <h1>Settings</h1>
            <p>Changes apply immediately. Values marked <span class="custom-dot"></span> differ from <code>config/firewall.php</code>.</p>
        </div>
    </div>

    <div class="settings-layout">
        <nav class="settings-nav" aria-label="Settings sections">
            <a href="#general">General</a>
            <a href="#attacks">Attack detection</a>
            <a href="#bots">Bots &amp; URLs</a>
            <a href="#honeypot">Honeypots</a>
            <a href="#threat-intel">Threat feeds</a>
            <a href="#challenge">Browser challenge</a>
            <a href="#csrf">CSRF</a>
            <a href="#rate">Rate limiting</a>
            <a href="#login">Brute force</a>
            <a href="#account-lockout">Account lockout</a>
            <a href="#headers">Security headers</a>
            <a href="#scan">Intrusion detection</a>
            <a href="#autoblock">Auto-block</a>
            <a href="#country">Countries</a>
            <a href="#admin">Admin access</a>
            <a href="#notifications">Notifications</a>
            <a href="#logging">Logging</a>
        </nav>

        <div>
            <form method="POST" action="{{ route('firewall.settings.update') }}">
                @csrf
                @method('PUT')

                <section class="card" id="general">
                    <h2>General</h2>
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'enabled', 'label' => 'Firewall enabled', 'help' => 'Master switch. When off, no request is inspected.'])
                    <div class="form-grid mt">
                        @include('firewall::partials.setting-input', $common + ['key' => 'mode', 'label' => 'Mode', 'type' => 'select', 'options' => ['block' => 'Block: stop malicious requests', 'monitor' => 'Monitor: log only, never block'], 'help' => 'Use monitor mode to tune rules on a live site. Blacklisted IPs are always blocked.'])
                        @include('firewall::partials.setting-input', $common + ['key' => 'response.status', 'label' => 'Blocked response status', 'type' => 'number', 'min' => 400, 'max' => 599])
                    </div>
                    <div class="mt">
                        @include('firewall::partials.setting-input', $common + ['key' => 'response.message', 'label' => 'Blocked response message', 'help' => 'Shown on the blocked page and in JSON responses.'])
                    </div>
                </section>

                <section class="card" id="attacks">
                    <h2>Attack detection</h2>
                    <p class="section-desc">Scans query strings, form and JSON bodies (keys and values) and the URL path.</p>
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'guards.sqli.enabled', 'label' => 'SQL injection', 'help' => 'UNION SELECT, tautologies, stacked queries, time-based blind injection.'])
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'guards.xss.enabled', 'label' => 'Cross-site scripting (XSS)', 'help' => 'Script tags, inline event handlers, javascript: URIs.'])
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'guards.lfi.enabled', 'label' => 'Path traversal / file inclusion', 'help' => '../../ sequences, /etc/passwd, php:// and other stream wrappers, null bytes.'])
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'guards.rce.enabled', 'label' => 'Remote command execution', 'help' => 'Shell command chaining, /bin/sh, Log4Shell-style lookups.'])
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'guards.php.enabled', 'label' => 'PHP code injection', 'help' => 'PHP tags, eval/system calls, object injection.'])
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'guards.nosql.enabled', 'label' => 'NoSQL injection', 'help' => 'MongoDB-style operators in input such as user[$ne]=1 or {"$gt": ""}.'])
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'guards.ssrf.enabled', 'label' => 'Server-side request forgery (SSRF)', 'help' => 'URLs pointing at localhost, private networks, cloud metadata (169.254.169.254) or gopher:// and similar schemes.'])
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'guards.ssti.enabled', 'label' => 'Template injection (SSTI)', 'help' => '{{7*7}} probes and Jinja, Twig, SpEL, Freemarker, ERB and Razor payloads.'])
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'guards.xxe.enabled', 'label' => 'XML external entities (XXE)', 'help' => 'External entity and DTD declarations, XInclude, billion laughs. Also scans raw XML request bodies.'])
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'inputs.scan_headers', 'label' => 'Also scan User-Agent and Referer headers'])
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'inputs.scan_cookies', 'label' => 'Also scan cookies', 'help' => 'Laravel\'s own cookies are encrypted; this mainly covers third-party and unencrypted cookies.'])
                    <div class="form-grid mt">
                        @include('firewall::partials.setting-input', $common + ['key' => 'inputs.except', 'label' => 'Ignored fields', 'type' => 'textarea', 'placeholder' => "password\nbody_html", 'help' => 'One field name per line. Wildcards allowed (*_html). Use for rich-text editors.'])
                        @include('firewall::partials.setting-input', $common + ['key' => 'skip_paths', 'label' => 'Skipped paths', 'type' => 'textarea', 'placeholder' => "webhooks/*\nhealth", 'help' => 'The firewall ignores these paths completely. One per line, wildcards allowed.'])
                    </div>
                </section>

                <section class="card" id="bots">
                    <h2>Bots &amp; URLs</h2>
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'guards.bots.enabled', 'label' => 'Block malicious user agents', 'help' => 'Vulnerability scanners and attack tools.'])
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'guards.bots.block_empty', 'label' => 'Block empty user agents', 'help' => 'May affect health checks and some API clients.'])
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'guards.url.enabled', 'label' => 'Block probe URLs', 'help' => 'Requests for paths like wp-login.php or /.env.'])
                    <div class="form-grid mt">
                        @include('firewall::partials.setting-input', $common + ['key' => 'guards.bots.patterns', 'label' => 'User agent patterns', 'type' => 'textarea', 'help' => 'Case-insensitive "contains" match, one per line.'])
                        @include('firewall::partials.setting-input', $common + ['key' => 'guards.url.patterns', 'label' => 'URL patterns', 'type' => 'textarea', 'help' => 'Plain text matches anywhere in the path; patterns with * match the whole path (*.sql).'])
                    </div>
                </section>

                <section class="card" id="honeypot">
                    <h2>Honeypots</h2>
                    <p class="section-desc">Trap URLs that no real visitor opens, and hidden form fields that only bots fill in. Add <code>@@firewallHoneypot</code> inside a form; add the <code>firewall.honeypot</code> middleware to its route to also reject submissions without the fields.</p>
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'guards.honeypot.enabled', 'label' => 'Enable honeypots'])
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'guards.honeypot.ban_on_trap', 'label' => 'Ban an IP the moment it opens a trap URL', 'help' => 'Uses the auto-block duration and escalation. When off, trap hits count toward auto-block like other violations.'])
                    <div class="form-grid mt">
                        @include('firewall::partials.setting-input', $common + ['key' => 'guards.honeypot.paths', 'label' => 'Trap URLs', 'type' => 'textarea', 'placeholder' => "phpinfo.php
server-status", 'help' => 'One path per line, wildcards allowed. Never list a page your app serves.'])
                        @include('firewall::partials.setting-input', $common + ['key' => 'guards.honeypot.min_seconds', 'label' => 'Minimum seconds to fill a form', 'type' => 'number', 'min' => 0, 'help' => 'Forms posted faster than this are from bots. 0 = off.'])
                    </div>
                </section>

                <section class="card" id="threat-intel">
                    <h2>Threat intelligence feeds</h2>
                    <p class="section-desc">Blocks IPs on public blocklists. Download them with <code>php artisan firewall:sync-feeds</code> and schedule it hourly.</p>
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'guards.threat_intel.enabled', 'label' => 'Block IPs listed in threat feeds', 'help' => 'Add "threat_intel" to the browser challenge guards to challenge instead of block (useful for Tor).'])
                    @if ($feeds !== [])
                        <div class="table-wrap mt feeds-table"><table class="table">
                            <thead><tr><th>Feed</th><th>Entries</th><th>Last sync</th><th></th></tr></thead>
                            <tbody>
                            @foreach ($feeds as $name => $feed)
                                <tr>
                                    <td><code>{{ $name }}</code></td>
                                    <td>{{ number_format($feed['count']) }}</td>
                                    <td>{{ $feed['synced_at'] ? \Illuminate\Support\Carbon::createFromTimestamp($feed['synced_at'])->diffForHumans() : 'never' }}</td>
                                    <td>@if ($feed['error'])<span class="badge badge-danger" title="{{ $feed['error'] }}">last sync failed</span>@endif</td>
                                </tr>
                            @endforeach
                            </tbody>
                        </table></div>
                    @endif
                    <div class="mt">
                        @include('firewall::partials.setting-input', $common + ['key' => 'guards.threat_intel.ignore_feeds', 'label' => 'Ignored feeds', 'type' => 'textarea', 'placeholder' => 'tor', 'help' => 'Feed names to download but not block on.'])
                    </div>
                </section>

                <section class="card" id="challenge">
                    <h2>Browser challenge</h2>
                    <p class="section-desc">Instead of a hard block, show a short proof-of-work page. Real browsers pass in about a second and get a clearance cookie; scripts stay blocked. API calls and form posts are still blocked outright.</p>
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'challenge.enabled', 'label' => 'Challenge instead of block for the guards below'])
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'challenge.under_attack', 'label' => 'Under attack mode: challenge every visitor', 'help' => 'Every browser page load needs a clearance cookie. Turn on during a flood, off afterwards.'])
                    <div class="form-grid mt">
                        @include('firewall::partials.setting-input', $common + ['key' => 'challenge.guards', 'label' => 'Guards that challenge', 'type' => 'textarea', 'placeholder' => "threat_intel
country
bots", 'help' => 'Guard keys, one per line: threat_intel, country, bots, rate_limit, url…'])
                        <div>
                            @include('firewall::partials.setting-input', $common + ['key' => 'challenge.difficulty', 'label' => 'Difficulty (bits)', 'type' => 'number', 'min' => 8, 'max' => 28, 'help' => '18 ≈ 0.5 s on a phone. Each extra bit doubles the work.'])
                            <div class="mt">
                                @include('firewall::partials.setting-input', $common + ['key' => 'challenge.clearance_minutes', 'label' => 'Clearance lasts (minutes)', 'type' => 'number', 'min' => 1])
                            </div>
                        </div>
                    </div>
                </section>

                <section class="card" id="csrf">
                    <h2>CSRF protection</h2>
                    <p class="section-desc">Laravel's CSRF token check stays in place. This adds a second layer: POST, PUT, PATCH and DELETE requests that a browser marks as coming from another site are rejected.</p>
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'guards.csrf.enabled', 'label' => 'Block cross-site state-changing requests', 'help' => 'Checks the Origin header, or Sec-Fetch-Site when Origin is missing.'])
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'guards.csrf.log_token_mismatch', 'label' => 'Log CSRF token mismatches (HTTP 419)', 'help' => 'Logged only. Never auto-blocks, since an expired session causes the same error.'])
                    <div class="form-grid mt">
                        @include('firewall::partials.setting-input', $common + ['key' => 'guards.csrf.except', 'label' => 'Excluded paths', 'type' => 'textarea', 'placeholder' => "api/*\npayment/callback", 'help' => 'Stateless APIs and anything excluded from Laravel\'s CSRF middleware (payment or SSO callbacks).'])
                        @include('firewall::partials.setting-input', $common + ['key' => 'guards.csrf.allowed_origins', 'label' => 'Trusted origins', 'type' => 'textarea', 'placeholder' => "app.example.com\n*.example.com", 'help' => 'Other sites allowed to post to this app. Your own domain is always allowed.'])
                    </div>
                </section>

                <section class="card" id="rate">
                    <h2>Rate limiting</h2>
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'guards.rate_limit.enabled', 'label' => 'Limit requests per IP', 'help' => 'Excess requests get HTTP 429 with Retry-After. Only the first rejected request per window is logged.'])
                    <div class="form-grid mt">
                        @include('firewall::partials.setting-input', $common + ['key' => 'guards.rate_limit.max_requests', 'label' => 'Global: max requests', 'type' => 'number', 'min' => 1])
                        @include('firewall::partials.setting-input', $common + ['key' => 'guards.rate_limit.per_seconds', 'label' => 'Global: per seconds', 'type' => 'number', 'min' => 1])
                    </div>
                    <div class="mt">
                        @include('firewall::partials.setting-input', $common + ['key' => 'guards.rate_limit.rules', 'label' => 'Public endpoint & API limits', 'type' => 'textarea', 'placeholder' => "api/* 120 60\nlogin 20 60", 'help' => 'One rule per line: path, max requests, seconds. Wildcards allowed. The first matching rule applies on top of the global limit.'])
                    </div>
                </section>

                <section class="card" id="login">
                    <h2>Brute force protection</h2>
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'guards.login.enabled', 'label' => 'Block IPs after repeated failed logins', 'help' => 'Uses Laravel\'s Auth "Failed" event, so it works with Breeze, Jetstream, Fortify and custom guards. Block duration follows the auto-block duration.'])
                    <div class="form-grid mt">
                        @include('firewall::partials.setting-input', $common + ['key' => 'guards.login.max_attempts', 'label' => 'Failed attempts', 'type' => 'number', 'min' => 1])
                        @include('firewall::partials.setting-input', $common + ['key' => 'guards.login.decay_minutes', 'label' => 'Within minutes', 'type' => 'number', 'min' => 1])
                    </div>
                </section>

                <section class="card" id="headers">
                    <h2>Security headers</h2>
                    <p class="section-desc">Added to every response that passes through the firewall. Headers your app sets itself are never overwritten. More headers can be set in <code>config/firewall.php</code>.</p>
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'headers.enabled', 'label' => 'Send security headers', 'help' => 'X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and removes X-Powered-By.'])
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'headers.hsts.enabled', 'label' => 'Strict-Transport-Security (HTTPS only)'])
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'headers.hsts.include_subdomains', 'label' => 'HSTS: include subdomains', 'help' => 'Only if every subdomain serves HTTPS.'])
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'headers.csp_report_only', 'label' => 'Content-Security-Policy in report-only mode', 'help' => 'Browsers report violations without enforcing them. Good for testing a new policy.'])
                    <div class="mt">
                        @include('firewall::partials.setting-input', $common + ['key' => 'headers.csp', 'label' => 'Content-Security-Policy', 'type' => 'textarea', 'placeholder' => "default-src 'self'; img-src 'self' data:; frame-ancestors 'self'", 'help' => 'Leave empty to send none.'])
                    </div>
                </section>

                <section class="card" id="scan">
                    <h2>Intrusion detection</h2>
                    <p class="section-desc">Scanners hunt for files by requesting many URLs that don't exist. A burst of 404 responses from one IP blocks it.</p>
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'guards.scan.enabled', 'label' => 'Block IPs that probe for missing pages'])
                    <div class="form-grid mt">
                        @include('firewall::partials.setting-input', $common + ['key' => 'guards.scan.max_not_found', 'label' => 'Not-found responses', 'type' => 'number', 'min' => 1])
                        @include('firewall::partials.setting-input', $common + ['key' => 'guards.scan.per_seconds', 'label' => 'Within seconds', 'type' => 'number', 'min' => 1])
                    </div>
                </section>

                <section class="card" id="account-lockout">
                    <h2>Account lockout</h2>
                    <p class="section-desc">Counts failed logins per e-mail or username, across all IPs, to stop botnets and credential stuffing. Locked accounts get HTTP 429 on the login form. Unlock with <code>php artisan firewall:unlock-account</code>.</p>
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'guards.account_lockout.enabled', 'label' => 'Lock accounts after repeated failed logins'])
                    <div class="form-grid mt">
                        @include('firewall::partials.setting-input', $common + ['key' => 'guards.account_lockout.max_attempts', 'label' => 'Failed attempts', 'type' => 'number', 'min' => 1])
                        @include('firewall::partials.setting-input', $common + ['key' => 'guards.account_lockout.decay_minutes', 'label' => 'Within minutes', 'type' => 'number', 'min' => 1])
                        @include('firewall::partials.setting-input', $common + ['key' => 'guards.account_lockout.lockout_minutes', 'label' => 'Lock for minutes', 'type' => 'number', 'min' => 1])
                    </div>
                </section>

                <section class="card" id="autoblock">
                    <h2>Auto-block</h2>
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'auto_block.enabled', 'label' => 'Blacklist repeat offenders automatically', 'help' => 'Counts attack-detection, bot, URL and country violations. Rate limiting does not count.'])
                    <div class="form-grid mt">
                        @include('firewall::partials.setting-input', $common + ['key' => 'auto_block.attempts', 'label' => 'Violations', 'type' => 'number', 'min' => 1])
                        @include('firewall::partials.setting-input', $common + ['key' => 'auto_block.frequency', 'label' => 'Within seconds', 'type' => 'number', 'min' => 1])
                        @include('firewall::partials.setting-input', $common + ['key' => 'auto_block.duration', 'label' => 'Block for minutes', 'type' => 'number', 'min' => 0, 'help' => '0 = permanently.'])
                        @include('firewall::partials.setting-input', $common + ['key' => 'auto_block.permanent_after', 'label' => 'Permanent after blocks', 'type' => 'number', 'min' => 0, 'help' => 'Repeat offenders: the Nth automatic block is permanent. 0 = never.'])
                    </div>
                </section>

                <section class="card" id="country">
                    <h2>Country restrictions</h2>
                    <p class="section-desc">
                        The country comes from a CDN header such as Cloudflare's <code>CF-IPCountry</code>, or from a local MaxMind GeoLite2 database
                        (<code>FIREWALL_GEOIP_DATABASE</code>, {{ $geoipConfigured ? 'configured' : 'not configured' }}). Visitors whose country can't be determined are allowed.
                    </p>
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'guards.country.enabled', 'label' => 'Enable country rules'])
                    <div class="form-grid mt">
                        @include('firewall::partials.setting-input', $common + ['key' => 'guards.country.mode', 'label' => 'Rule', 'type' => 'select', 'options' => ['deny' => 'Block the listed countries', 'allow' => 'Allow only the listed countries']])
                        @include('firewall::partials.setting-input', $common + ['key' => 'guards.country.header', 'label' => 'Country header'])
                    </div>
                    <div class="mt">
                        @include('firewall::partials.setting-input', $common + ['key' => 'guards.country.countries', 'label' => 'Countries', 'type' => 'textarea', 'placeholder' => "RU\nKP", 'help' => 'Two-letter ISO codes, one per line or comma separated.'])
                    </div>
                </section>

                <section class="card" id="admin">
                    <h2>Admin access</h2>
                    <p class="section-desc">
                        When set, only these IPs can open this dashboard and any route using the <code>firewall.admin</code> middleware. Everyone else gets a 404.
                        Your IP is <code>{{ $currentIp }}</code>.
                        @if ($staticAdminIps !== []) Always allowed from <code>FIREWALL_ADMIN_IPS</code>: <code>{{ implode(', ', $staticAdminIps) }}</code>. @endif
                    </p>
                    @include('firewall::partials.setting-input', $common + ['key' => 'admin.allowed_ips', 'label' => 'Admin IP allowlist', 'type' => 'textarea', 'placeholder' => $currentIp."\n10.0.0.0/8", 'help' => 'One IP, CIDR range or wildcard per line. Leave empty to allow any IP (login and the viewFirewall gate still apply). Locked out? Run php artisan firewall:reset-settings admin.allowed_ips.'])
                </section>

                <section class="card" id="notifications">
                    <h2>Notifications</h2>
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'notifications.enabled', 'label' => 'Send security alerts'])
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'notifications.on_ip_blocked', 'label' => 'When an IP is blocked automatically'])
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'notifications.on_attack', 'label' => 'On every blocked attack', 'help' => 'SQLi, XSS, scanners and so on. Throttled per IP and attack type.'])
                    <div class="form-grid mt">
                        @include('firewall::partials.setting-input', $common + ['key' => 'notifications.mail', 'label' => 'E-mail recipients', 'type' => 'textarea', 'placeholder' => 'security@example.com', 'help' => 'Uses your app\'s mail settings. One address per line.'])
                        <div>
                            @include('firewall::partials.setting-input', $common + ['key' => 'notifications.webhook_url', 'label' => 'Webhook URL', 'placeholder' => 'https://hooks.slack.com/services/…', 'help' => 'Slack and Discord incoming webhooks work as is. Must use https://.'])
                            <div class="mt">
                                @include('firewall::partials.setting-input', $common + ['key' => 'notifications.throttle_minutes', 'label' => 'At most one alert per IP and type every (minutes)', 'type' => 'number', 'min' => 0])
                            </div>
                        </div>
                    </div>
                    <p class="help">Alerts are queued when your app runs a queue worker, so they never slow down requests.</p>
                </section>

                <section class="card" id="logging">
                    <h2>Logging</h2>
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'log.enabled', 'label' => 'Record events in the database'])
                    @include('firewall::partials.setting-toggle', $common + ['key' => 'log.blacklisted_requests', 'label' => 'Log every request from blacklisted IPs', 'help' => 'Off by default. Under a flood this writes one row per request.'])
                    <div class="form-grid mt">
                        @include('firewall::partials.setting-input', $common + ['key' => 'log.retention_days', 'label' => 'Keep events for days', 'type' => 'number', 'min' => 1, 'help' => 'Schedule php artisan firewall:prune to apply it.'])
                    </div>
                </section>

                <div class="savebar" id="fw-savebar">
                    <span class="muted" data-idle>Dashboard path, middleware and cache settings live in <code>config/firewall.php</code>.</span>
                    <span class="dirty-note" data-dirty hidden><span class="dot"></span>You have unsaved changes</span>
                    <button class="btn btn-primary" type="submit">@include('firewall::partials.icon', ['name' => 'check-circle', 'size' => 15]) Save settings</button>
                </div>
            </form>

            <div class="actions mt">
                <form method="POST" action="{{ route('firewall.settings.test-notification') }}">
                    @csrf
                    <button class="btn" type="submit">@include('firewall::partials.icon', ['name' => 'bolt', 'size' => 15]) Send test notification</button>
                </form>
                <form method="POST" action="{{ route('firewall.settings.reset') }}" onsubmit="return confirm('Discard all dashboard changes and use the config file defaults?')">
                    @csrf
                    <button class="btn btn-danger" type="submit" @disabled($overridden === [])>Reset to config defaults</button>
                </form>
            </div>
        </div>
    </div>

    @push('firewall-scripts')
        <script @if ($fwNonce = \Illuminate\Support\Facades\Vite::cspNonce()) nonce="{{ $fwNonce }}" @endif>
            (function () {
                // Highlight the section in view in the side navigation.
                var links = {};
                document.querySelectorAll('.settings-nav a').forEach(function (a) { links[a.getAttribute('href').slice(1)] = a; });
                if ('IntersectionObserver' in window) {
                    var observer = new IntersectionObserver(function (entries) {
                        entries.forEach(function (entry) {
                            if (!entry.isIntersecting || !links[entry.target.id]) return;
                            Object.values(links).forEach(function (a) { a.classList.remove('active'); });
                            links[entry.target.id].classList.add('active');
                        });
                    }, { rootMargin: '-20% 0px -70% 0px' });
                    document.querySelectorAll('section.card[id]').forEach(function (section) { observer.observe(section); });
                }

                // Show an "unsaved changes" hint once anything is edited.
                var bar = document.getElementById('fw-savebar');
                var form = bar && bar.closest('form');
                if (!form) return;
                function dirty() {
                    bar.classList.add('is-dirty');
                    bar.querySelector('[data-idle]').hidden = true;
                    bar.querySelector('[data-dirty]').hidden = false;
                }
                form.addEventListener('input', dirty);
                form.addEventListener('change', dirty);
                window.addEventListener('beforeunload', function (e) {
                    if (bar.classList.contains('is-dirty') && !form.dataset.submitting) { e.preventDefault(); e.returnValue = ''; }
                });
                form.addEventListener('submit', function () { form.dataset.submitting = '1'; });
            })();
        </script>
    @endpush
@endsection
