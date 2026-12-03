<?php

namespace Shieldwall\Firewall\Tests\Feature;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Event;
use Shieldwall\Firewall\Events\AttackDetected;
use Shieldwall\Firewall\Events\IpBlocked;
use Shieldwall\Firewall\Facades\Firewall as FirewallFacade;
use Shieldwall\Firewall\Firewall;
use Shieldwall\Firewall\Guards\Guard;
use Shieldwall\Firewall\Models\FirewallIp;
use Shieldwall\Firewall\Models\FirewallLog;
use Shieldwall\Firewall\Support\Settings;
use Shieldwall\Firewall\Support\Violation;
use Shieldwall\Firewall\Tests\TestCase;

class FirewallMiddlewareTest extends TestCase
{
    public function test_clean_requests_pass(): void
    {
        $this->get('/test?q=hello+world')->assertOk()->assertSee('ok');
        $this->post('/test', ['name' => "O'Reilly", 'bio' => 'Loves rock and roll'])->assertOk();

        $this->assertSame(0, FirewallLog::count());
    }

    public function test_sql_injection_is_blocked_and_logged(): void
    {
        Event::fake([AttackDetected::class]);

        $response = $this->fromIp('203.0.113.9')
            ->get('/test?id='.urlencode("1' OR '1'='1"))
            ->assertForbidden()
            ->assertSee('Access denied');

        $log = FirewallLog::sole();
        $response->assertSee('#'.$log->id); // reference on the blocked page = event ID
        $this->assertSame('sqli', $log->type);
        $this->assertSame('203.0.113.9', $log->ip);
        $this->assertSame('id', $log->field);
        $this->assertTrue($log->blocked);

        Event::assertDispatched(AttackDetected::class, fn ($e) => $e->violation->type === 'sqli' && $e->blocked);
    }

    public function test_xss_in_post_body_is_blocked(): void
    {
        $this->post('/test', ['comment' => '<script>alert(1)</script>'])->assertForbidden();

        $this->assertSame('xss', FirewallLog::sole()->type);
    }

    public function test_json_requests_get_json_response(): void
    {
        $this->postJson('/api/items', ['name' => '<img src=x onerror=alert(1)>'])
            ->assertForbidden()
            ->assertJson(['message' => config('firewall.response.message')]);
    }

    public function test_monitor_mode_logs_without_blocking(): void
    {
        app(Settings::class)->save(['mode' => 'monitor']);

        $this->get('/test?q='.urlencode('<script>x</script>'))->assertOk();

        $log = FirewallLog::sole();
        $this->assertFalse($log->blocked);
    }

    public function test_disabled_firewall_does_nothing(): void
    {
        config(['firewall.enabled' => false]);

        $this->get('/test?q='.urlencode('<script>x</script>'))->assertOk();
        $this->assertSame(0, FirewallLog::count());
    }

    public function test_whitelisted_ip_bypasses_all_checks(): void
    {
        FirewallFacade::whitelist('10.0.0.0/8');

        $this->fromIp('10.1.2.3')->get('/test?q='.urlencode('<script>x</script>'))->assertOk();
        $this->fromIp('11.1.2.3')->get('/test?q='.urlencode('<script>x</script>'))->assertForbidden();
    }

    public function test_config_whitelist_and_blacklist(): void
    {
        config(['firewall.whitelist' => ['192.0.2.10'], 'firewall.blacklist' => ['198.51.100.*']]);

        $this->fromIp('192.0.2.10')->get('/test?q='.urlencode('<script>x</script>'))->assertOk();
        $this->fromIp('198.51.100.77')->get('/test')->assertForbidden();
    }

    public function test_blacklisted_ip_is_blocked_even_in_monitor_mode(): void
    {
        app(Settings::class)->save(['mode' => 'monitor']);
        $rule = FirewallFacade::block('203.0.113.50', 'test');

        $this->fromIp('203.0.113.50')->get('/test')->assertForbidden();
        $this->fromIp('203.0.113.51')->get('/test')->assertOk();

        $this->assertSame(1, $rule->fresh()->hits);
        $this->assertSame(0, FirewallLog::count(), 'Blacklisted hits are not logged by default');
    }

    public function test_expired_blacklist_entries_are_ignored(): void
    {
        FirewallIp::create(['ip' => '203.0.113.60', 'type' => 'blacklist', 'expires_at' => now()->subMinute()]);

        $this->fromIp('203.0.113.60')->get('/test')->assertOk();
    }

    public function test_temporary_block_expires(): void
    {
        FirewallFacade::block('203.0.113.61', null, 10);
        $this->fromIp('203.0.113.61')->get('/test')->assertForbidden();

        $this->travel(11)->minutes();
        app()->forgetScopedInstances();

        $this->fromIp('203.0.113.61')->get('/test')->assertOk();
    }

    public function test_repeat_offenders_are_auto_blocked(): void
    {
        Event::fake([IpBlocked::class]);
        app(Settings::class)->save(['auto_block.attempts' => 3, 'auto_block.duration' => 30]);

        for ($i = 0; $i < 3; $i++) {
            $this->fromIp('203.0.113.70')->get('/test?q='.urlencode("' or 1=1--"))->assertForbidden();
        }

        $rule = FirewallIp::where('ip', '203.0.113.70')->sole();
        $this->assertSame('blacklist', $rule->type);
        $this->assertSame('auto', $rule->source);
        $this->assertEqualsWithDelta(now()->addMinutes(30)->timestamp, $rule->expires_at->timestamp, 5);

        // Now even a clean request is blocked.
        app()->forgetScopedInstances();
        $this->fromIp('203.0.113.70')->get('/test')->assertForbidden();

        Event::assertDispatched(IpBlocked::class);
    }

    public function test_bad_bots_are_blocked(): void
    {
        $this->withHeader('User-Agent', 'sqlmap/1.7.2#stable (https://sqlmap.org)')->get('/test')->assertForbidden();
        $this->assertSame('bots', FirewallLog::sole()->type);
    }

    public function test_empty_user_agent_only_blocked_when_enabled(): void
    {
        $this->withHeader('User-Agent', '')->get('/test')->assertOk();

        app(Settings::class)->save(['guards.bots.block_empty' => true]);
        app()->forgetScopedInstances();

        $this->withHeader('User-Agent', '')->get('/test')->assertForbidden();
    }

    public function test_probe_urls_are_blocked(): void
    {
        $this->get('/wp-login.php')->assertForbidden();
        $this->get('/.env')->assertForbidden();
        $this->get('/backup/db.sql')->assertForbidden();
        $this->get('/bakery')->assertNotFound();

        $this->assertSame(['url', 'url', 'url'], FirewallLog::pluck('type')->all());
    }

    public function test_rate_limit_returns_429_and_logs_once(): void
    {
        app(Settings::class)->save(['guards.rate_limit.max_requests' => 3, 'guards.rate_limit.per_seconds' => 60]);

        for ($i = 0; $i < 3; $i++) {
            $this->get('/test')->assertOk();
        }

        $this->get('/test')->assertStatus(429)->assertHeader('Retry-After');
        $this->get('/test')->assertStatus(429);

        $this->assertSame(1, FirewallLog::where('type', 'rate_limit')->count());
        $this->assertSame(0, FirewallIp::count(), 'Rate limiting never auto-blocks');
    }

    public function test_country_rules(): void
    {
        app(Settings::class)->save([
            'guards.country.enabled' => true,
            'guards.country.mode' => 'deny',
            'guards.country.countries' => ['KP', 'RU'],
        ]);

        $this->withHeader('CF-IPCountry', 'kp')->get('/test')->assertForbidden();
        $this->withHeader('CF-IPCountry', 'DE')->get('/test')->assertOk();
        $this->get('/test')->assertOk();

        app(Settings::class)->save(['guards.country.mode' => 'allow', 'guards.country.countries' => ['PK']]);
        app()->forgetScopedInstances();

        $this->withHeader('CF-IPCountry', 'PK')->get('/test')->assertOk();
        $this->withHeader('CF-IPCountry', 'US')->get('/test')->assertForbidden();
    }

    public function test_dashboard_settings_override_config(): void
    {
        app(Settings::class)->save(['guards.xss.enabled' => false]);

        $this->get('/test?q='.urlencode('<script>x</script>'))->assertOk();
        $this->get('/test?q='.urlencode("1' or '1'='1"))->assertForbidden();
    }

    public function test_skip_paths(): void
    {
        app(Settings::class)->save(['skip_paths' => ['webhooks/*']]);

        $this->get('/webhooks/stripe?payload='.urlencode('<script>x</script>'))->assertOk();
    }

    public function test_custom_guards_can_be_registered(): void
    {
        Firewall::extend(new class implements Guard
        {
            public function key(): string
            {
                return 'no_admin';
            }

            public function label(): string
            {
                return 'No admin';
            }

            public function check(Request $request, Settings $settings): ?Violation
            {
                return $request->query('role') === 'admin' ? new Violation('no_admin', 'Admin role requested') : null;
            }
        });

        $this->get('/test?role=user')->assertOk();
        $this->get('/test?role=admin')->assertForbidden();
        $this->assertSame('no_admin', FirewallLog::sole()->type);
    }

    public function test_firewall_survives_missing_tables(): void
    {
        $this->artisan('migrate:rollback');
        app()->forgetScopedInstances();

        $this->get('/test')->assertOk();
        $this->get('/test?q='.urlencode('<script>x</script>'))->assertForbidden();
    }
}
