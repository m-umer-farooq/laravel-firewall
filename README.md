# Shieldwall Firewall for Laravel

A web application firewall (WAF) for **Laravel 10, 11, 12 and 13**. It comes as an installable Composer package and has its own **admin dashboard**.

## Features

| Feature | How it works |
|---|---|
| **WAF / attack blocking** | Every request is inspected before it reaches your app. Attacks get a 403 page, or JSON for API clients |
| **SQL injection protection** | UNION SELECT, tautologies (`' OR '1'='1`), stacked queries, time-based blind injection, schema probing |
| **XSS protection** | Script tags, inline event handlers, `javascript:` URIs, dangerous tags, DOM manipulation |
| **More attack detection** | Path traversal and file inclusion, shell command injection, PHP code and object injection, Log4Shell-style lookups |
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
4. Guards run in order: country, bots, URL, CSRF, rate limit, SQLi, XSS, LFI, RCE, PHP. The attack guards also scan the User-Agent and Referer headers. The first violation is logged and, in block mode, the request gets 403 (or 429 for a rate limit).
5. Each violation (except rate limits and CSRF token mismatches) counts toward **auto-block**. With the defaults, 5 violations in 5 minutes means a 60-minute ban, and the 3rd ban is permanent.
6. After your app responds, the firewall checks for 404 bursts (scanners) and 419s (CSRF token mismatches).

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
```

Schedule pruning in `routes/console.php`:

```php
use Illuminate\Support\Facades\Schedule;

Schedule::command('firewall:prune')->daily();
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

The suite has 164 tests on Orchestra Testbench. It passes on Laravel 10, 11, 12 and 13, and covers every guard, including false-positive checks on ordinary text and real browser headers. It also covers IP matching, escalation, the admin allowlist, CSRF, scan detection, notifications, the dashboard and the commands.

## Limits worth knowing

A pattern-based WAF is a strong extra layer, not a replacement for secure code. Keep using Eloquent and query bindings, Blade's `{{ }}` escaping, validation and CSRF protection. Country rules depend on a trusted header from your CDN. Without a CDN that sets it, those rules are skipped.

## License

MIT
