# Shieldwall Firewall for Laravel

A web application firewall (WAF) for **Laravel 10, 11, 12 and 13**. It comes as an installable Composer package and has its own **admin dashboard**.

## Features

| Feature | How it works |
|---|---|
| **WAF / attack blocking** | Every request is inspected before it reaches your app. Attacks get a 403 page, or JSON for API clients |
| **SQL injection protection** | UNION SELECT, tautologies (`' OR '1'='1`), stacked queries, time-based blind injection, schema probing |
| **XSS protection** | Script tags, inline event handlers, `javascript:` URIs, dangerous tags, DOM manipulation |
| **More attack detection** | Path traversal and file inclusion, shell command injection, PHP code and object injection, Log4Shell-style lookups |
| **NoSQL, SSRF, SSTI and XXE protection** | MongoDB operator injection (`password[$ne]=x`), URLs aimed at localhost, private networks or cloud metadata, template injection (`{{7*7}}`, Jinja, Twig, SpEL, Freemarker), XML external entities in form input and raw XML bodies |
| **Honeypots** | Trap URLs that ban an IP on the first hit, and a `@firewallHoneypot` Blade directive that adds a hidden field plus a signed timestamp to catch form bots |
| **Threat intelligence feeds** | Tor exit nodes, Spamhaus DROP, AbuseIPDB and any custom IP list, compiled into a fast lookup index |
| **Browser challenge** | A proof-of-work page instead of a hard 403 for suspicious-but-maybe-human traffic, plus an "under attack" mode that challenges every visitor |
| **Account lockout** | Locks an e-mail/username after repeated failed logins from any number of IPs, which stops botnets and credential stuffing |
| **Security headers** | `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, HSTS and an optional Content-Security-Policy, never overriding what your app sets |
| **Prometheus metrics** | A token-protected `/firewall-metrics` endpoint with event counters, recent events, IP rules and feed sizes |
| **Cloudflare edge sync** | Mirrors the blacklist to Cloudflare IP Access Rules, so banned IPs are stopped before they reach your server |
| **Import / export** | Move IP rules and dashboard settings between environments as JSON, and download the event log as CSV |
| **CSRF protection** | On top of Laravel's CSRF token: blocks cross-site POST, PUT, PATCH and DELETE (Origin / Sec-Fetch-Site) and logs token mismatches (419) |
| **Intrusion detection** | Logs every violation, and detects scanners by their burst of 404s |
| **IP blacklist / whitelist** | Exact IPs, CIDR ranges (IPv4 and IPv6) and wildcards, permanent or temporary, from the dashboard, the CLI or code |
| **Persistent IP blocking** | Bans are stored in the database, so they survive cache clears and deploys. Repeat offenders are escalated to permanent bans |
| **Admin IP allowlisting** | Restricts the firewall dashboard, and any route you choose (`firewall.admin`), to trusted IPs |
| **Country-based blocking** | Allow-list or deny-list using a CDN header (Cloudflare `CF-IPCountry`) or a local MaxMind GeoLite2 database |
| **Bot and scanner detection** | Blocks sqlmap, nikto, nuclei and similar tools, and probes like `wp-login.php` or `/.env` |
| **Brute-force login protection** | Blocks an IP after too many failed logins (any auth stack that fires Laravel's `Failed` event) |
| **Public endpoint and API rate limiting** | A global per-IP limit plus per-endpoint rules such as `api/* 120 60` or `login 20 60` (HTTP 429 with `Retry-After`) |
| **Security event logging** | Searchable event log with the matched field and payload, client IP, country and user |
| **Notifications** | E-mail and webhook alerts (Slack and Discord work as is), throttled and queued |
| **Admin dashboard** | Overview, events, IP rules and every setting, editable at runtime without a deploy |

It also has a **monitor mode** that logs attacks without blocking them, Artisan commands, events and custom guards. It fails open: if the database or cache is unavailable, it falls back to the config file and never takes your app down.

---

## Requirements

| Laravel | PHP | Tested with |
|---|---|---|
| 10.x | 8.1+ | Laravel 10.50, Testbench 8 |
| 11.x | 8.2+ | Laravel 11.57, Testbench 9 |
| 12.x | 8.2+ | Laravel 12.75, Testbench 10 |
| 13.x | 8.3+ | Laravel 13.45, Testbench 11 |

> Laravel 10 and 11 no longer receive security fixes. Recent Composer versions refuse to install them because of open advisories. That's a property of the framework version, not this package. Upgrading the app is the real fix.

## Installation

```bash
composer require m-umer-farooq/laravel-firewall
php artisan firewall:install
```

`firewall:install` publishes `config/firewall.php` and runs the migrations, which create three tables: `firewall_settings`, `firewall_ips` and `firewall_logs`.

That's all you need. The middleware is registered **globally**, so it runs before routing and also catches scanners probing URLs that don't exist.

> **Tip:** whitelist your own IP first: `php artisan firewall:whitelist 203.0.113.10`

### Local development (path repository)

To install the package into an app from a local folder:

```bash
composer config repositories.firewall '{"type":"path","url":"../laravel13-firewall"}'
composer require m-umer-farooq/laravel-firewall:@dev
php artisan firewall:install
```

## The dashboard

Open **`/firewall`**. You can change the path with `FIREWALL_PATH`.

| Page | What it does |
|---|---|
| **Overview** | Events and blocks in the last 24h, a 14-day chart, attack types, top offending IPs, and which guards are on |
| **Events** | Searchable, filterable log of every flagged request, with the matched field and payload. One click blocks the IP |
| **IP rules** | Manage the blacklist and whitelist with CIDR, wildcards and expiry. Includes a button to whitelist yourself |
| **Settings** | Every guard, threshold, pattern, ignored field, endpoint limit, country, admin allowlist, notification and logging option. Includes a "Send test notification" button |

Dashboard values are stored in `firewall_settings` and **override** `config/firewall.php`. Only values that differ from the config are stored. Use **Reset to config defaults** to drop them all.

### Authorizing access

The dashboard uses the `web` and `auth` middleware plus the `viewFirewall` gate. By default the gate **only allows access in the `local` environment**. To open it up in production, define the gate in `App\Providers\AppServiceProvider::boot()`:

```php
use Illuminate\Support\Facades\Gate;

Gate::define('viewFirewall', function ($user) {
    return in_array($user->email, [
        'admin@your-app.test',
    ]);
});
```

Use `FIREWALL_DASHBOARD=false` to disable the dashboard completely.

### Admin IP allowlist

Under **Settings → Admin access** you can list the IPs and ranges that may open the dashboard. Everyone else gets a 404. The same list protects your own admin area:

```php
Route::middleware(['auth', 'firewall.admin'])->prefix('admin')->group(function () {
    // ...
});
```

The dashboard refuses to save a list that doesn't include your current IP. IPs in `FIREWALL_ADMIN_IPS` are always allowed and can't be removed from the dashboard. If you're ever locked out, run:

```bash
php artisan firewall:reset-settings admin.allowed_ips
```

## Configuration

Every option is documented in `config/firewall.php`. The most useful environment variables are:

```dotenv
FIREWALL_ENABLED=true
FIREWALL_MODE=block            # or "monitor": log only
FIREWALL_GLOBAL=true           # false = only the middleware groups listed in config
FIREWALL_WHITELIST=127.0.0.1,10.0.0.0/8
FIREWALL_BLACKLIST=
FIREWALL_PATH=firewall
FIREWALL_ADMIN_IPS=203.0.113.10        # always allowed into the dashboard
FIREWALL_NOTIFY_MAIL=security@example.com
FIREWALL_NOTIFY_WEBHOOK=https://hooks.slack.com/services/...
FIREWALL_GEOIP_DATABASE=/var/lib/GeoIP/GeoLite2-Country.mmdb
FIREWALL_CACHE_STORE=redis     # optional, defaults to your default store
FIREWALL_DB_CONNECTION=        # optional
```

IPs in `FIREWALL_WHITELIST` can't be removed from the dashboard. That makes it a reliable way back in if you ever lock yourself out.

### Behind a load balancer, Cloudflare or another proxy

The firewall uses `$request->ip()`. If your app runs behind a proxy, configure [trusted proxies](https://laravel.com/docs/requests#configuring-trusted-proxies) in `bootstrap/app.php`. Otherwise every visitor looks like the proxy's IP, and **blocking one visitor would block them all**.

```php
->withMiddleware(function (Middleware $middleware) {
    $middleware->trustProxies(at: '*'); // or your proxy's IP ranges
})
```

### Rate limiting public endpoints and APIs

There is one global per-IP limit (300 requests per minute by default) plus endpoint rules, one per line: `path max seconds`.

```
api/* 120 60
login 20 60
register 10 60
forgot-password 5 60
```

The first matching rule applies on top of the global limit. Rate-limited requests get HTTP 429 with `Retry-After`. They never trigger auto-block, and only the first rejected request in each window is logged.

### CSRF

Laravel's own CSRF token check keeps working as usual. The firewall adds a second layer: a POST, PUT, PATCH or DELETE that the browser marks as coming from another site is rejected. It uses the `Origin` header, or `Sec-Fetch-Site` when that is missing.

- `api/*` is excluded by default, because token-authenticated APIs are often called cross-origin.
- Add any path you exclude from Laravel's CSRF middleware, such as a payment or SSO callback, to **CSRF → Excluded paths**.
- Add partner sites that may post to you to **Trusted origins**. Wildcards like `*.example.com` work.

Token mismatches (HTTP 419) are logged but never auto-block, because an expired session causes the same error.

### Intrusion detection and persistent blocking

- An IP producing more than 30 404s in 60 seconds is treated as a scanner and blocked. Both numbers are configurable.
- Automatic bans last `auto_block.duration` minutes. With `permanent_after = 3`, an IP's third automatic ban is permanent.
- Expired bans are kept for the log retention period, so repeat offenders are recognized when they come back.

### Country blocking without a CDN

```bash
composer require geoip2/geoip2
```

Download the free GeoLite2-Country database from MaxMind and set `FIREWALL_GEOIP_DATABASE` to its path. The CDN header is used first when it is present. To use another source, bind your own `Shieldwall\Firewall\Support\CountryResolver` subclass.

### Notifications

Turn alerts on under **Settings → Notifications** and add e-mail addresses (sent with your app's mailer), a webhook URL, or both. The webhook must use `https://`. It receives JSON with `text` and `content` keys, so Slack and Discord incoming webhooks work as is.

- **When an IP is blocked automatically** is on by default.
- **On every blocked attack** is opt-in.
- Alerts are throttled per IP and event type (15 minutes by default).
- Alerts are queued when you run a queue worker.
- A broken mail server or webhook never affects requests.

### Rich text editors and false positives

Fields that legitimately contain HTML or code, such as a WYSIWYG body, can be excluded from attack detection. Add them under **Settings → Attack detection → Ignored fields** (wildcards like `*_html` work), or in `inputs.except`. Whole paths, such as webhooks, can be skipped with `skip_paths`.

To check new rules on a live site without blocking anyone, run in **monitor mode** for a while and review the **Events** page.

### NoSQL, SSRF, template injection and XXE

Four more attack-pattern guards are on by default and work like the SQLi and XSS guards:

- **NoSQL injection** catches MongoDB-style operators such as `user[$ne]=1` or `{"password": {"$gt": ""}}`. Operator keys are checked even inside ignored fields like `password`, because that's exactly where the classic login bypass goes.
- **SSRF** only looks at values that are URLs. It flags URLs pointing at loopback, private ranges, link-local and cloud metadata addresses (`169.254.169.254`, `metadata.google.internal`), obfuscated forms like `http://2130706433/`, rebinding domains like `*.nip.io`, and schemes such as `gopher://` and `dict://`. An app that legitimately accepts internal URLs (for example a self-hosted webhook tester) should add that field to the ignored fields.
- **Template injection** flags `{{7*7}}`-style probes and sandbox escapes for Jinja, Twig, Spring EL, Freemarker, ERB and Razor. A plain `{{ name }}` placeholder is fine.
- **XXE** flags external entities, external DTDs, XInclude and entity-expansion bombs, in form input and in raw XML request bodies (which Laravel doesn't parse).

### Honeypots

Two kinds of trap, both on by default:

**Trap URLs.** Paths in `guards.honeypot.paths` (`phpinfo.php`, `server-status`, `shell.php` and so on) are never opened by real visitors, so the first request bans the IP using the auto-block duration and escalation. Don't list a page your app actually serves.

**Form honeypots.** Add the directive inside any form:

```blade
<form method="POST" action="/contact">
    @csrf
    @firewallHoneypot
    ...
</form>
```

It renders a visually hidden text field that only bots fill in, and an encrypted timestamp. A submission with the field filled, a tampered timestamp, or posted less than `min_seconds` (2) after the form was rendered is blocked. Forms without the directive are unaffected. To also reject bots that strip unknown fields, add the route middleware:

```php
Route::post('/contact', ContactController::class)->middleware('firewall.honeypot');
```

### Threat intelligence feeds

```bash
php artisan firewall:sync-feeds
```

downloads the feeds in `guards.threat_intel.feeds` and compiles them into one index in your cache store: exact IPs in a hash map, CIDR ranges merged and binary-searched. A lookup takes microseconds even with tens of thousands of entries. Then turn on **Settings → Threat feeds**. Out of the box:

| Feed | Source | Notes |
|---|---|---|
| `tor` | Tor Project bulk exit list | Consider challenging instead of blocking Tor (see below) |
| `spamhaus_drop`, `spamhaus_drop_v6` | Spamhaus DROP (JSON) | Hijacked and criminal netblocks. Spamhaus asks for at most one download per hour |
| `abuseipdb` | AbuseIPDB blacklist | Enabled when `ABUSEIPDB_API_KEY` is set. Confidence 90+ by default |

Any URL that serves one IP or CIDR per line (with `#` or `;` comments), JSON lines, or a JSON array with `ip`/`cidr` keys works as a custom feed:

```php
'feeds' => [
    'my_list' => ['url' => 'https://example.com/blocklist.txt', 'headers' => ['Authorization' => 'Bearer ...']],
],
```

A feed that fails to download keeps its previous copy. Feed hits are logged as `threat_intel` and never escalate to a ban. Because the index lives in the cache store, all servers share it when you use Redis or a database cache, and `php artisan cache:clear` empties it until the next sync.

### Browser challenge

Hard-blocking a whole country or all of Tor also blocks real people. With **Settings → Browser challenge** on, the guards listed in `challenge.guards` (default: `threat_intel` and `country`) show a "Checking your browser" page instead. The page has the browser find a SHA-256 proof of work (difficulty 18 takes about half a second on a phone), then sets a signed `firewall_clearance` cookie bound to the IP and user agent for `clearance_minutes`. Scripts without JavaScript never get through, and each attempt costs a bot CPU time.

- Only page loads (GET, not JSON or AJAX) are challenged. API calls and form posts from those visitors are still blocked outright.
- Forged, expired, replayed and too-easy solutions are rejected and logged as `challenge`.
- **Under attack mode** challenges every browser page load. Turn it on during a flood and off afterwards.
- The verification endpoint is `POST /_firewall/challenge` (`challenge.path`). It needs no session or CSRF token.
- `crypto.subtle` only exists on HTTPS pages (and `localhost`), so the challenge needs HTTPS in production.
- Adding `rate_limit` to the list is possible, but a visitor with a clearance cookie then skips the rate limit, so keep the clearance short if you do.

### Account lockout

Per-IP brute-force protection can't stop a botnet that tries each password from a different IP. Account lockout counts failed logins per e-mail or username (the `fields` option) across all IPs. After 20 failures in 15 minutes, login POSTs for that account (to the `paths`, default `login`) get HTTP 429 with `Retry-After` for 30 minutes. A successful login resets the counter, and `php artisan firewall:unlock-account jane@example.com` lifts a lock.

A lockout never bans an IP, because the person behind it may be the account owner. It does mean an attacker can keep a known account locked, which is the usual trade-off; raise `max_attempts` if that matters more to you.

### Security headers

On by default, for every response that passes through the firewall: `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: strict-origin-when-cross-origin`, `Strict-Transport-Security` (HTTPS only), and `X-Powered-By` is removed. Headers your app sets itself always win. Add `Permissions-Policy`, `Cross-Origin-Opener-Policy` or anything else under `headers.values`, and set a Content-Security-Policy from the dashboard or `FIREWALL_CSP`. Use **report-only** mode to try a new policy first.

If your app is embedded in iframes on other sites, set `'X-Frame-Options' => null`.

### Prometheus metrics

```dotenv
FIREWALL_METRICS=true
FIREWALL_METRICS_TOKEN=a-long-random-string
```

```yaml
# prometheus.yml
scrape_configs:
  - job_name: laravel-firewall
    metrics_path: /firewall-metrics
    authorization:
      credentials: a-long-random-string
    static_configs:
      - targets: ['app.example.com']
```

Without the token (or an IP in `metrics.allowed_ips`) the endpoint answers 404. It exposes `firewall_up`, `firewall_events_total{type,action}` (counters kept in the cache store), `firewall_events_last_24h{type}`, `firewall_ip_rules{list,source}` and `firewall_threat_feed_entries{feed}`.

### Cloudflare edge sync

```dotenv
FIREWALL_CLOUDFLARE_ENABLED=true
FIREWALL_CLOUDFLARE_TOKEN=...      # needs "Firewall Services: Edit" on the zone
FIREWALL_CLOUDFLARE_ZONE_ID=...    # or FIREWALL_CLOUDFLARE_ACCOUNT_ID for all zones
```

Each new block is pushed to Cloudflare IP Access Rules right away (queued when you run a worker), so the attacker is stopped at the edge. Schedule `firewall:cloudflare-sync` to remove unblocked and expired IPs and to catch anything that failed. Only rules whose notes start with `[shieldwall]` are touched, so rules you created by hand are safe. Cloudflare accepts single IPs and IPv4 `/16` and `/24` (IPv6 `/32`, `/48`, `/64`) ranges; wildcards like `203.0.113.*` are converted, and other ranges are listed as skipped. Set `cloudflare.mode` to `managed_challenge` to challenge at the edge instead of blocking.

### Import, export and CSV

- **IP rules → Export rules & settings** downloads a JSON file with every active IP rule and dashboard setting; **Import** loads one (the CLI equivalents are `firewall:export` and `firewall:import`, with `--replace` and `--without-settings`). An import never locks out the admin who runs it.
- **Events → Export CSV** downloads the event log with the current filters. Values that start with `=`, `+`, `-` or `@` are prefixed with `'` so attack payloads can't run as spreadsheet formulas.

### Running only on some routes

```php
// config/firewall.php
'middleware' => ['global' => false, 'groups' => ['web']],
```

Or apply the `firewall` alias per route: `Route::middleware('firewall')->group(...)`.

Note that in this mode, requests that don't match a route (404s) aren't inspected.

## How a request is checked

1. Firewall disabled, or path in `skip_paths`: **allowed**
2. IP whitelisted: **allowed** (no further checks)
3. IP blacklisted: **blocked** (even in monitor mode)
4. In "under attack" mode, a browser without a clearance cookie gets the challenge page.
5. Guards run in order: country, threat feeds, bots, honeypot, URL, CSRF, rate limit, account lockout, SQLi, XSS, LFI, RCE, PHP, NoSQL, SSRF, SSTI, XXE. The attack guards also scan the User-Agent and Referer headers. The first violation is logged and, in block mode, the request gets 403 (or 429 for a rate limit).
   Guards listed under `challenge.guards` show the challenge page instead (page loads only), and are skipped for visitors with a valid clearance cookie.
6. Each violation (except rate limits, threat-feed hits, account lockouts and CSRF token mismatches) counts toward **auto-block**. Honeypot trap URLs ban right away. With the defaults, 5 violations in 5 minutes means a 60-minute ban, and the 3rd ban is permanent.
7. After your app responds, the firewall checks for 404 bursts (scanners) and 419s (CSRF token mismatches).

8. Security headers are added to the response, blocked or not.

Requests to the dashboard skip the attack-pattern guards so you can save settings containing patterns, but IP rules still apply to them.

## Artisan commands

```bash
php artisan firewall:install                           # publish config + migrate
php artisan firewall:status                            # guards, activity, all IP rules
php artisan firewall:block 203.0.113.7 --minutes=60 --reason="abuse"
php artisan firewall:block 198.51.100.0/24             # permanent range block
php artisan firewall:unblock 203.0.113.7
php artisan firewall:whitelist 10.0.0.0/8
php artisan firewall:whitelist 10.0.0.0/8 --remove
php artisan firewall:prune                             # delete old events + long-expired rules
php artisan firewall:reset-settings                    # drop dashboard overrides (or one key)
php artisan firewall:sync-feeds                        # download threat intelligence feeds
php artisan firewall:cloudflare-sync                   # mirror the blacklist to Cloudflare
php artisan firewall:unlock-account jane@example.com   # lift an account lockout
php artisan firewall:export rules.json                 # IP rules + dashboard settings as JSON
php artisan firewall:import rules.json --replace       # ...and back
```

Schedule the maintenance commands in `routes/console.php`:

```php
use Illuminate\Support\Facades\Schedule;

Schedule::command('firewall:prune')->daily();
Schedule::command('firewall:sync-feeds')->hourly();          // if you use threat feeds
Schedule::command('firewall:cloudflare-sync')->everyFiveMinutes(); // if you use Cloudflare sync
```

## Using it from code

```php
use Shieldwall\Firewall\Facades\Firewall;

Firewall::block('203.0.113.7', 'Chargeback fraud', minutes: 1440);
Firewall::unblock('203.0.113.7');
Firewall::whitelist('192.0.2.0/24', 'Office');
Firewall::isBlocked($request->ip());
Firewall::settings()->get('mode');
```

### Events

| Event | When |
|---|---|
| `Shieldwall\Firewall\Events\AttackDetected` | Every violation (`$event->violation`, `$event->request`, `$event->blocked`) |
| `Shieldwall\Firewall\Events\IpBlocked` | An IP is blacklisted, manually or automatically (`$event->rule`) |

For example, to get notified about auto-blocks:

```php
Event::listen(IpBlocked::class, function (IpBlocked $event) {
    if ($event->rule->source === 'auto') {
        Notification::route('slack', config('services.slack.security'))
            ->notify(new IpWasBlocked($event->rule));
    }
});
```

### Custom guards

```php
use Illuminate\Http\Request;
use Shieldwall\Firewall\Guards\Guard;
use Shieldwall\Firewall\Support\{Settings, Violation};

class BlockTorExitNodes implements Guard
{
    public function key(): string { return 'tor'; }
    public function label(): string { return 'Tor exit nodes'; }

    public function check(Request $request, Settings $settings): ?Violation
    {
        return $request->header('CF-IPCountry') === 'T1'
            ? new Violation('tor', 'Tor exit node')
            : null;
    }
}

// AppServiceProvider::boot()
\Shieldwall\Firewall\Firewall::extend(BlockTorExitNodes::class);
```

A custom guard is on unless `guards.{key}.enabled` is set to `false` in config.

## Customizing views

```bash
php artisan vendor:publish --tag=firewall-views       # dashboard + blocked page
php artisan vendor:publish --tag=firewall-migrations  # then set database.load_migrations = false
```

The blocked page is `resources/views/vendor/firewall/blocked.blade.php`. You can also set `response.view` to any view of your own. It receives `$message`, `$status`, `$ip` and `$reference`. The reference is the event ID, such as `#42`, so a visitor who reports a false positive gives you something you can look up under **Events**. It is `null` when logging is off.

## Testing the package

```bash
composer install
composer test
```

The suite has 249 tests on Orchestra Testbench, and GitHub Actions runs it on every supported PHP and Laravel combination. It passes on Laravel 10, 11, 12 and 13, and covers every guard, including false-positive checks on ordinary text and real browser headers. It also covers IP matching, escalation, the admin allowlist, CSRF, scan detection, honeypots, threat feeds, the browser challenge, account lockout, security headers, metrics, Cloudflare sync, import/export, notifications, the dashboard and the commands.

## Limits worth knowing

A pattern-based WAF is a strong extra layer, not a replacement for secure code. Keep using Eloquent and query bindings, Blade's `{{ }}` escaping, validation and CSRF protection. Country rules depend on a trusted header from your CDN. Without a CDN that sets it, those rules are skipped.

## License

MIT
