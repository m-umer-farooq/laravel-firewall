<?php

/*
|--------------------------------------------------------------------------
| Shieldwall Firewall
|--------------------------------------------------------------------------
|
| These values are the defaults. Every option marked "(dashboard)" can be
| overridden at runtime from the settings page; dashboard values are stored
| in the `firewall_settings` table and take precedence over this file.
|
*/

return [

    // (dashboard) Master switch.
    'enabled' => env('FIREWALL_ENABLED', true),

    // (dashboard) "block" stops malicious requests. "monitor" only logs them,
    // which is handy while tuning rules on a live site.
    'mode' => env('FIREWALL_MODE', 'block'),

    /*
    |--------------------------------------------------------------------------
    | Middleware registration
    |--------------------------------------------------------------------------
    |
    | The middleware alias "firewall" is always registered.
    |
    | global = true (recommended): runs on every request before routing, so it
    | also catches scanners probing URLs that don't exist (404s).
    |
    | global = false: appended only to the route middleware groups listed in
    | "groups". Requests that don't match a route are then NOT inspected.
    |
    */
    'middleware' => [
        'global' => env('FIREWALL_GLOBAL', true),
        'groups' => ['web', 'api'],
    ],

    /*
    |--------------------------------------------------------------------------
    | Static IP lists
    |--------------------------------------------------------------------------
    |
    | IPs added here can't be removed from the dashboard, which makes the
    | whitelist a safe recovery path if you ever lock yourself out. Entries may
    | be exact IPs, CIDR ranges (10.0.0.0/8, 2001:db8::/32) or wildcards
    | (192.168.1.*). Use comma separated values in the env variables.
    |
    */
    'whitelist' => array_filter(explode(',', (string) env('FIREWALL_WHITELIST', ''))),
    'blacklist' => array_filter(explode(',', (string) env('FIREWALL_BLACKLIST', ''))),

    /*
    |--------------------------------------------------------------------------
    | Guards
    |--------------------------------------------------------------------------
    */
    'guards' => [

        // (dashboard) Attack-pattern guards scan query strings, form/JSON
        // bodies and the request path.
        'sqli' => ['enabled' => true],
        'xss' => ['enabled' => true],
        'lfi' => ['enabled' => true],
        'rce' => ['enabled' => true],
        'php' => ['enabled' => true],

        // (dashboard) More attack classes: MongoDB-style operator injection
        // (user[$ne]=1), server-side request forgery (URLs pointing at
        // localhost, private networks or cloud metadata), server-side
        // template injection ({{7*7}}, Jinja/Twig/SpEL/Freemarker payloads)
        // and XML external entities (also scans raw XML request bodies).
        'nosql' => ['enabled' => true],
        'ssrf' => ['enabled' => true],
        'ssti' => ['enabled' => true],
        'xxe' => ['enabled' => true],

        // (dashboard) Honeypots. Requesting a trap URL bans the IP at once
        // (no legitimate visitor ever opens them). Add @firewallHoneypot to a
        // form to include a hidden field that only bots fill in, plus a
        // signed timestamp that rejects forms submitted in under
        // "min_seconds". The "firewall.honeypot" route middleware also
        // rejects submissions that leave the fields out.
        'honeypot' => [
            'enabled' => true,
            'ban_on_trap' => true,
            'paths' => [
                'phpinfo.php', 'info.php', 'server-status', '.ds_store', 'backup.zip',
                'administrator/index.php', 'shell.php', 'wso.php', 'c99.php', 'r57.php',
            ],
            'field' => 'hp_website',
            'time_field' => 'hp_time',
            'min_seconds' => 2,
        ],

        // (dashboard) Threat intelligence feeds. Download them with
        // `php artisan firewall:sync-feeds` (schedule it hourly), then turn
        // this on. Lookups use a compiled index in the cache store, so tens of
        // thousands of entries cost microseconds per request. Add any feed
        // that serves one IP or CIDR per line, or JSON with "ip"/"cidr" keys.
        'threat_intel' => [
            'enabled' => false,
            'ignore_feeds' => [],
            'timeout' => 30,
            'feeds' => [
                'tor' => [
                    'enabled' => true,
                    'url' => 'https://check.torproject.org/torbulkexitlist',
                ],
                'spamhaus_drop' => [
                    'enabled' => true,
                    'url' => 'https://www.spamhaus.org/drop/drop_v4.json',
                ],
                'spamhaus_drop_v6' => [
                    'enabled' => true,
                    'url' => 'https://www.spamhaus.org/drop/drop_v6.json',
                ],
                'abuseipdb' => [
                    // Needs a free API key from abuseipdb.com.
                    'enabled' => (bool) env('ABUSEIPDB_API_KEY'),
                    'url' => 'https://api.abuseipdb.com/api/v2/blacklist',
                    'headers' => ['Key' => env('ABUSEIPDB_API_KEY'), 'Accept' => 'text/plain'],
                    'query' => ['confidenceMinimum' => 90],
                ],
            ],
        ],

        // (dashboard) Block known scanner / malicious user agents.
        'bots' => [
            'enabled' => true,
            'block_empty' => false,
            'patterns' => [
                'sqlmap', 'nikto', 'nmap', 'masscan', 'acunetix', 'nessus', 'netsparker',
                'wpscan', 'dirbuster', 'gobuster', 'havij', 'zgrab', 'nuclei', 'w3af',
                'openvas', 'jorgee', 'morfeus', 'zmeu', 'fimap', 'commix', 'arachni',
            ],
        ],

        // (dashboard) Block requests whose path contains any of these
        // fragments. Defaults catch common vulnerability probes.
        'url' => [
            'enabled' => true,
            'patterns' => [
                'wp-admin', 'wp-login.php', 'xmlrpc.php', 'wp-config', '/.env', '/.git/',
                '/.aws/', '/.ssh/', 'phpmyadmin', '/vendor/phpunit', 'eval-stdin.php',
                '/cgi-bin/', '*.sql', '*.bak',
            ],
        ],

        // (dashboard) Country rules use a header set by your CDN / proxy
        // (Cloudflare sends CF-IPCountry). "deny" blocks the listed
        // countries, "allow" blocks everything except them.
        'country' => [
            'enabled' => false,
            'header' => 'CF-IPCountry',
            'mode' => 'deny',
            'countries' => [],

            // Optional: absolute path to a MaxMind GeoLite2-Country.mmdb file
            // (requires `composer require geoip2/geoip2`). Used when the
            // header is missing, so country blocking works without a CDN.
            'maxmind_database' => env('FIREWALL_GEOIP_DATABASE'),
        ],

        // (dashboard) Per-IP rate limiting. "max_requests" / "per_seconds"
        // is the global limit for every request. "rules" add tighter limits
        // for public or API endpoints: one rule per line, "path max seconds".
        // The first matching rule applies on top of the global limit.
        'rate_limit' => [
            'enabled' => true,
            'max_requests' => 300,
            'per_seconds' => 60,
            'rules' => [
                'api/* 120 60',
                'login 20 60',
                'register 10 60',
                'forgot-password 5 60',
                'reset-password* 10 60',
                'contact 10 60',
            ],
        ],

        // (dashboard) Cross-site request forgery. Laravel's own CSRF token
        // check stays in place; this adds an Origin / Sec-Fetch-Site check for
        // state-changing requests (POST, PUT, PATCH, DELETE) and logs token
        // mismatches (HTTP 419). Add any path you exclude from Laravel's CSRF
        // middleware (payment or SSO callbacks) to "except".
        'csrf' => [
            'enabled' => true,
            'log_token_mismatch' => true,
            'except' => ['api/*'],
            'allowed_origins' => [],
        ],

        // (dashboard) Intrusion detection: an IP that triggers too many 404
        // responses in a short time is probing for files and gets blocked.
        'scan' => [
            'enabled' => true,
            'max_not_found' => 30,
            'per_seconds' => 60,
        ],

        // (dashboard) Brute force protection: block an IP after too many
        // failed logins (listens to Laravel's Auth "Failed" event).
        'login' => [
            'enabled' => true,
            'max_attempts' => 10,
            'decay_minutes' => 15,
        ],

        // (dashboard) Per-account lockout: after "max_attempts" failed logins
        // for the same e-mail/username (from any number of IPs), login POSTs
        // for that account get HTTP 429 for "lockout_minutes". Stops botnets
        // and credential stuffing that rotate IPs. A successful login resets
        // the counter; `php artisan firewall:unlock-account` lifts a lock.
        'account_lockout' => [
            'enabled' => true,
            'max_attempts' => 20,
            'decay_minutes' => 15,
            'lockout_minutes' => 30,
            'fields' => ['email', 'username'],
            'paths' => ['login'],
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Browser challenge
    |--------------------------------------------------------------------------
    |
    | (dashboard) Instead of a hard 403, show a proof-of-work page for the
    | guards listed in "guards". A real browser solves it in about a second
    | and gets a clearance cookie (bound to its IP and user agent) for
    | "clearance_minutes". Scripts without JavaScript stay blocked. API and
    | non-GET requests are still blocked outright.
    |
    | "under_attack" challenges every browser page load (like a CDN's
    | "under attack" mode). Each extra difficulty bit doubles the work.
    |
    */
    'challenge' => [
        'enabled' => false,
        'under_attack' => false,
        'guards' => ['threat_intel', 'country'],
        'difficulty' => 18,
        'clearance_minutes' => 60,
        'path' => '_firewall/challenge',
        'cookie' => 'firewall_clearance',
        'view' => 'firewall::challenge',
    ],

    /*
    |--------------------------------------------------------------------------
    | Security headers
    |--------------------------------------------------------------------------
    |
    | (dashboard) Added to every response that passes through the firewall
    | middleware. Headers your app already set are never overwritten. Set a
    | value to null to leave that header out. HSTS is only sent over HTTPS.
    |
    */
    'headers' => [
        'enabled' => env('FIREWALL_HEADERS', true),
        'values' => [
            'X-Content-Type-Options' => 'nosniff',
            'X-Frame-Options' => 'SAMEORIGIN',
            'Referrer-Policy' => 'strict-origin-when-cross-origin',
            'Permissions-Policy' => null, // e.g. 'camera=(), microphone=(), geolocation=()'
            'Cross-Origin-Opener-Policy' => null, // e.g. 'same-origin'
        ],
        'csp' => env('FIREWALL_CSP'),
        'csp_report_only' => false,
        'hsts' => [
            'enabled' => true,
            'max_age' => 31536000,
            'include_subdomains' => false,
            'preload' => false,
        ],
        'remove' => ['X-Powered-By'],
    ],

    // (dashboard) Automatically blacklist an IP that triggers `attempts`
    // violations within `frequency` seconds, for `duration` minutes
    // (0 = permanent).
    // (dashboard) "permanent_after": once an IP has been auto-blocked this many
    // times, the next block is permanent (0 = never escalate).
    'auto_block' => [
        'enabled' => true,
        'attempts' => 5,
        'frequency' => 300,
        'duration' => 60,
        'permanent_after' => 3,
    ],

    // Input handling for the attack-pattern guards.
    'inputs' => [
        // (dashboard) Field names never scanned (supports wildcards, e.g. "*_html").
        'except' => ['password', 'password_confirmation', 'current_password', '_token'],

        // Values longer than this are truncated before scanning.
        'max_length' => 65536,

        // (dashboard) Also scan the User-Agent and Referer headers, and
        // non-Laravel cookies (Laravel's own cookies are encrypted).
        'scan_headers' => true,
        'scan_cookies' => false,
    ],

    // (dashboard) Paths (wildcards allowed) the firewall ignores completely.
    // The dashboard path is skipped by the attack guards automatically, but IP
    // rules still apply to it.
    'skip_paths' => [],

    'log' => [
        // (dashboard) Store violations in the firewall_logs table.
        'enabled' => true,

        // (dashboard) Also log each request from an already blacklisted IP.
        // Off by default to keep the table small during floods.
        'blacklisted_requests' => false,

        // (dashboard) Used by `php artisan firewall:prune`.
        'retention_days' => 30,
    ],

    /*
    |--------------------------------------------------------------------------
    | Notifications
    |--------------------------------------------------------------------------
    |
    | (dashboard) Alerts by e-mail and/or webhook. The webhook receives JSON
    | with "text" and "content" keys, so a Slack or Discord incoming webhook URL
    | works as is. Alerts are throttled per IP and event type. They are queued
    | when your app has a queue worker.
    |
    */
    'notifications' => [
        'enabled' => false,
        'mail' => array_filter(explode(',', (string) env('FIREWALL_NOTIFY_MAIL', ''))),
        'webhook_url' => env('FIREWALL_NOTIFY_WEBHOOK'),
        'on_ip_blocked' => true,
        'on_attack' => false,
        'throttle_minutes' => 15,
    ],

    /*
    |--------------------------------------------------------------------------
    | Admin IP allowlist
    |--------------------------------------------------------------------------
    |
    | (dashboard) When not empty, only these IPs / ranges can open the firewall
    | dashboard, or any route using the "firewall.admin" middleware (e.g. your
    | own /admin area). Entries in FIREWALL_ADMIN_IPS are always allowed and
    | can't be removed from the dashboard.
    |
    */
    'admin' => [
        'allowed_ips' => [],
        'static_ips' => array_filter(explode(',', (string) env('FIREWALL_ADMIN_IPS', ''))),
    ],

    'response' => [
        // (dashboard) Status and message for blocked requests.
        'status' => 403,
        'message' => 'Access denied. Your request was blocked by the firewall.',

        // Blade view used for HTML responses; JSON requests get JSON.
        'view' => 'firewall::blocked',
    ],

    /*
    |--------------------------------------------------------------------------
    | Dashboard
    |--------------------------------------------------------------------------
    |
    | Access is controlled by the "viewFirewall" gate. By default it only
    | allows access in the local environment; define your own gate in a service
    | provider to open it up in production (see README).
    |
    */
    /*
    |--------------------------------------------------------------------------
    | Prometheus metrics
    |--------------------------------------------------------------------------
    |
    | GET /{path} in Prometheus text format. Requires the bearer token, or a
    | request from one of "allowed_ips". Otherwise the endpoint is a 404.
    |
    */
    'metrics' => [
        'enabled' => env('FIREWALL_METRICS', false),
        'path' => env('FIREWALL_METRICS_PATH', 'firewall-metrics'),
        'token' => env('FIREWALL_METRICS_TOKEN'),
        'allowed_ips' => [],
    ],

    /*
    |--------------------------------------------------------------------------
    | Cloudflare edge sync
    |--------------------------------------------------------------------------
    |
    | Mirror the blacklist to Cloudflare IP Access Rules so banned IPs are
    | stopped at the edge. New blocks are pushed right away (queued); run
    | `php artisan firewall:cloudflare-sync` every few minutes to remove
    | unblocked and expired IPs. Create an API token with "Account Firewall
    | Access Rules: Edit" (or zone "Firewall Services: Edit"). Only rules whose
    | notes start with [notes_prefix] are managed.
    |
    */
    'cloudflare' => [
        'enabled' => env('FIREWALL_CLOUDFLARE_ENABLED', false),
        'api_token' => env('FIREWALL_CLOUDFLARE_TOKEN'),
        'zone_id' => env('FIREWALL_CLOUDFLARE_ZONE_ID'),
        'account_id' => env('FIREWALL_CLOUDFLARE_ACCOUNT_ID'),
        'mode' => 'block', // block | challenge | managed_challenge | js_challenge
        'notes_prefix' => 'shieldwall',
        'sync_on_block' => true,
    ],

    'dashboard' => [
        'enabled' => env('FIREWALL_DASHBOARD', true),
        'path' => env('FIREWALL_PATH', 'firewall'),
        'domain' => env('FIREWALL_DOMAIN'),
        'middleware' => ['web', 'auth'],
    ],

    'database' => [
        // Connection for the firewall tables (null = default connection).
        'connection' => env('FIREWALL_DB_CONNECTION'),

        // Load migrations straight from the package. Set false if you
        // publish them with `php artisan vendor:publish --tag=firewall-migrations`.
        'load_migrations' => true,
    ],

    'cache' => [
        // Cache store for settings, IP rules and counters (null = default).
        'store' => env('FIREWALL_CACHE_STORE'),
        'prefix' => 'firewall:',
    ],

];
