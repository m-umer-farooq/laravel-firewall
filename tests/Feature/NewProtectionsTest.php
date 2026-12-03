<?php

namespace Shieldwall\Firewall\Tests\Feature;

use Illuminate\Http\Request;
use Shieldwall\Firewall\Firewall;
use Shieldwall\Firewall\Guards\RateLimitGuard;
use Shieldwall\Firewall\Models\FirewallIp;
use Shieldwall\Firewall\Models\FirewallLog;
use Shieldwall\Firewall\Support\CountryResolver;
use Shieldwall\Firewall\Support\Settings;
use Shieldwall\Firewall\Tests\TestCase;

class NewProtectionsTest extends TestCase
{
    /* ---------------- Endpoint / API rate limiting ---------------- */

    public function test_endpoint_rules_are_parsed(): void
    {
        $this->assertSame(['api/*', 60, 30], RateLimitGuard::parseRule('/api/* 60 30'));
        $this->assertSame(['login', 5, 60], RateLimitGuard::parseRule('login|5|60'));
        $this->assertNull(RateLimitGuard::parseRule('api/* sixty 60'));
        $this->assertNull(RateLimitGuard::parseRule('api/* 0 60'));
        $this->assertNull(RateLimitGuard::parseRule('api/*'));
    }

    public function test_api_endpoint_limit_applies_before_global_limit(): void
    {
        app(Settings::class)->save(['guards.rate_limit.rules' => ['api/* 2 60']]);

        $this->postJson('/api/items')->assertOk();
        $this->postJson('/api/items')->assertOk();
        $this->postJson('/api/items')->assertStatus(429)->assertHeader('Retry-After');

        // Other endpoints only use the (much higher) global limit.
        $this->get('/test')->assertOk();

        $this->assertStringContainsString('endpoint "api/*"', FirewallLog::where('type', 'rate_limit')->sole()->description);
    }

    public function test_public_login_endpoint_limit(): void
    {
        app(Settings::class)->save(['guards.rate_limit.rules' => ['login 3 60']]);

        for ($i = 0; $i < 3; $i++) {
            $this->post('/login')->assertOk();
        }

        $this->post('/login')->assertStatus(429);
    }

    /* ---------------- CSRF ---------------- */

    public function test_cross_origin_post_is_blocked(): void
    {
        $this->withHeader('Origin', 'https://evil.example')->post('/test')->assertForbidden();
        $this->assertSame('csrf', FirewallLog::sole()->type);
    }

    public function test_same_origin_and_trusted_origins_pass(): void
    {
        $this->withHeader('Origin', 'http://localhost')->post('/test')->assertOk();

        app(Settings::class)->save(['guards.csrf.allowed_origins' => ['*.partner.example']]);
        app()->forgetScopedInstances();

        $this->withHeader('Origin', 'https://shop.partner.example')->post('/test')->assertOk();
    }

    public function test_sec_fetch_site_cross_site_is_blocked_without_origin(): void
    {
        $this->withHeader('Sec-Fetch-Site', 'cross-site')->post('/test')->assertForbidden();
        $this->withHeader('Sec-Fetch-Site', 'same-origin')->post('/test')->assertOk();
    }

    public function test_safe_methods_and_excluded_paths_are_not_checked(): void
    {
        $this->withHeader('Origin', 'https://evil.example')->get('/test')->assertOk();
        $this->withHeaders(['Origin' => 'https://evil.example', 'Accept' => 'application/json'])->post('/api/items')->assertOk();
    }

    public function test_csrf_token_mismatch_is_logged_but_not_auto_blocked(): void
    {
        app(Settings::class)->save(['auto_block.attempts' => 1]);

        $this->post('/expired-form')->assertStatus(419);
        $this->post('/expired-form')->assertStatus(419);

        $this->assertSame(2, FirewallLog::where('type', 'csrf')->count());
        $this->assertSame(0, FirewallIp::count());
    }

    /* ---------------- Intrusion detection (404 scanning) ---------------- */

    public function test_404_scanner_is_blocked(): void
    {
        app(Settings::class)->save(['guards.scan.max_not_found' => 3, 'guards.scan.per_seconds' => 60]);

        foreach (['/a', '/b', '/c'] as $path) {
            $this->fromIp('203.0.113.90')->get($path)->assertNotFound();
        }
        $this->assertSame(0, FirewallIp::count());

        $this->fromIp('203.0.113.90')->get('/d')->assertNotFound(); // 4th: detected
        $this->assertSame('scan', FirewallLog::sole()->type);
        $this->assertSame('auto', FirewallIp::where('ip', '203.0.113.90')->sole()->source);

        app()->forgetScopedInstances();
        $this->fromIp('203.0.113.90')->get('/test')->assertForbidden();
        $this->fromIp('203.0.113.91')->get('/test')->assertOk();
    }

    /* ---------------- Persistent blocking / escalation ---------------- */

    public function test_repeat_offenders_are_blocked_permanently(): void
    {
        app(Settings::class)->save(['auto_block.duration' => 60, 'auto_block.permanent_after' => 3]);
        $firewall = app(Firewall::class);

        $first = $firewall->autoBlock('203.0.113.95', 'test');
        $this->assertSame(1, $first->strikes);
        $this->assertNotNull($first->expires_at);

        $this->travel(2)->hours(); // ban expired, offender comes back
        $second = $firewall->autoBlock('203.0.113.95', 'test');
        $this->assertSame(2, $second->strikes);
        $this->assertNotNull($second->expires_at);

        $third = $firewall->autoBlock('203.0.113.95', 'test');
        $this->assertSame(3, $third->strikes);
        $this->assertNull($third->expires_at, 'Third strike is permanent');
        $this->assertStringContainsString('permanent', $third->reason);
    }

    public function test_blocks_survive_a_cache_flush(): void
    {
        app(Firewall::class)->block('203.0.113.96');

        cache()->flush();
        app()->forgetScopedInstances();

        $this->fromIp('203.0.113.96')->get('/test')->assertForbidden();
    }

    /* ---------------- Admin IP allowlist ---------------- */

    public function test_admin_allowlist_protects_dashboard_and_custom_routes(): void
    {
        $this->actingAsAdmin();
        app(Settings::class)->save(['admin.allowed_ips' => ['10.0.0.0/8']]);

        $this->fromIp('10.1.1.1')->get('/firewall')->assertOk();
        $this->fromIp('10.1.1.1')->get('/admin-area')->assertOk();

        $this->fromIp('192.0.2.1')->get('/firewall')->assertNotFound();
        $this->fromIp('192.0.2.1')->get('/admin-area')->assertNotFound();
    }

    public function test_no_allowlist_means_no_ip_restriction(): void
    {
        $this->fromIp('192.0.2.1')->get('/admin-area')->assertOk();
    }

    public function test_static_admin_ips_from_env_are_always_allowed(): void
    {
        config(['firewall.admin.static_ips' => ['198.51.100.7']]);

        $this->fromIp('198.51.100.7')->get('/admin-area')->assertOk();
        $this->fromIp('198.51.100.8')->get('/admin-area')->assertNotFound();
    }

    /* ---------------- Country (resolver / GeoIP) ---------------- */

    public function test_country_can_come_from_a_custom_resolver_without_cdn_header(): void
    {
        $this->app->instance(CountryResolver::class, new class extends CountryResolver
        {
            public function fromDatabase(string $ip): ?string
            {
                return $ip === '203.0.113.30' ? 'KP' : 'DE';
            }
        });

        app(Settings::class)->save(['guards.country.enabled' => true, 'guards.country.countries' => ['KP']]);

        $this->fromIp('203.0.113.30')->get('/test')->assertForbidden();
        $this->fromIp('203.0.113.31')->get('/test')->assertOk();
        $this->assertSame('KP', FirewallLog::sole()->country);
    }

    public function test_country_normalization(): void
    {
        $this->assertSame('PK', CountryResolver::normalize(' pk '));
        $this->assertSame('T1', CountryResolver::normalize('T1'));
        $this->assertNull(CountryResolver::normalize('XX'));
        $this->assertNull(CountryResolver::normalize('Pakistan'));
    }

    /* ---------------- Header scanning ---------------- */

    public function test_attacks_in_headers_are_detected(): void
    {
        $this->withHeader('Referer', "https://x.example/?q=' UNION SELECT password FROM users--")->get('/test')->assertForbidden();
        $this->withHeader('User-Agent', '<script>alert(1)</script>')->get('/test')->assertForbidden();
    }

    public function test_real_browser_headers_are_not_flagged(): void
    {
        $agents = [
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15',
            'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0',
            'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148',
            'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
            'curl/8.5.0',
        ];

        foreach ($agents as $agent) {
            $this->withHeaders(['User-Agent' => $agent, 'Referer' => 'https://www.google.com/search?q=laravel+firewall&hl=en'])
                ->get('/test')->assertOk();
        }

        $this->assertSame(0, FirewallLog::count());
    }
}
