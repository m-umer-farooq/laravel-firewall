<?php

namespace Shieldwall\Firewall\Tests\Feature;

use Illuminate\Support\Facades\Blade;
use Shieldwall\Firewall\Models\FirewallIp;
use Shieldwall\Firewall\Models\FirewallLog;
use Shieldwall\Firewall\Support\Settings;
use Shieldwall\Firewall\Tests\TestCase;

class HoneypotAndHeadersTest extends TestCase
{
    protected function defineRoutes($router): void
    {
        parent::defineRoutes($router);

        $router->middleware(['web', 'firewall.honeypot'])->post('/contact', fn () => 'sent');
        $router->middleware('web')->get('/framed', fn () => response('x')->header('X-Frame-Options', 'DENY'));
    }

    /* ---------------- Honeypot ---------------- */

    public function test_trap_url_bans_the_ip_immediately(): void
    {
        $this->fromIp('203.0.113.50')->get('/phpinfo.php')->assertForbidden();

        $rule = FirewallIp::sole();
        $this->assertSame('203.0.113.50', $rule->ip);
        $this->assertSame('auto', $rule->source);
        $this->assertSame('honeypot', FirewallLog::sole()->type);

        app()->forgetScopedInstances();
        $this->fromIp('203.0.113.50')->get('/test')->assertForbidden();
    }

    public function test_trap_url_without_instant_ban_only_counts(): void
    {
        app(Settings::class)->save(['guards.honeypot.ban_on_trap' => false]);

        $this->get('/server-status')->assertForbidden();
        $this->assertSame(0, FirewallIp::count());
    }

    public function test_filled_honeypot_field_is_blocked(): void
    {
        $this->post('/test', ['name' => 'Bot', 'hp_website' => 'http://spam.example'])->assertForbidden();
        $this->assertSame('honeypot', FirewallLog::sole()->type);
    }

    public function test_form_submitted_too_fast_is_blocked(): void
    {
        $this->post('/test', ['name' => 'Bot', 'hp_website' => '', 'hp_time' => encrypt(time())])->assertForbidden();
        $this->assertStringContainsString('after it was rendered', FirewallLog::sole()->description);
    }

    public function test_tampered_timestamp_is_blocked(): void
    {
        $this->post('/test', ['hp_time' => 'not-encrypted'])->assertForbidden();
    }

    public function test_human_form_submission_passes(): void
    {
        $this->post('/test', ['name' => 'Jane', 'hp_website' => '', 'hp_time' => encrypt(time() - 10)])->assertOk();
        $this->post('/test', ['name' => 'Form without honeypot'])->assertOk();
    }

    public function test_route_middleware_requires_the_fields(): void
    {
        $this->post('/contact', ['message' => 'hi'])->assertForbidden();

        app()->forgetScopedInstances();
        $this->post('/contact', ['message' => 'hi', 'hp_website' => '', 'hp_time' => encrypt(time() - 10)])->assertOk();
    }

    public function test_blade_directive_renders_hidden_fields(): void
    {
        $html = Blade::render('<form>@firewallHoneypot</form>');

        $this->assertStringContainsString('name="hp_website"', $html);
        $this->assertStringContainsString('name="hp_time"', $html);
        $this->assertStringContainsString('aria-hidden="true"', $html);
        $this->assertStringContainsString('tabindex="-1"', $html);
    }

    /* ---------------- Security headers ---------------- */

    public function test_security_headers_are_added(): void
    {
        $this->get('/test')
            ->assertOk()
            ->assertHeader('X-Content-Type-Options', 'nosniff')
            ->assertHeader('X-Frame-Options', 'SAMEORIGIN')
            ->assertHeader('Referrer-Policy', 'strict-origin-when-cross-origin')
            ->assertHeaderMissing('Strict-Transport-Security')
            ->assertHeaderMissing('Content-Security-Policy');
    }

    public function test_blocked_responses_get_headers_too(): void
    {
        $this->get('/test?q='.urlencode("' OR '1'='1"))->assertForbidden()->assertHeader('X-Content-Type-Options', 'nosniff');
    }

    public function test_headers_set_by_the_app_are_kept(): void
    {
        $this->get('/framed')->assertHeader('X-Frame-Options', 'DENY');
    }

    public function test_hsts_only_over_https(): void
    {
        $this->get('https://localhost/test')->assertHeader('Strict-Transport-Security', 'max-age=31536000');

        app(Settings::class)->save(['headers.hsts.include_subdomains' => true]);
        app()->forgetScopedInstances();

        $this->get('https://localhost/test')->assertHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }

    public function test_csp_and_report_only(): void
    {
        app(Settings::class)->save(['headers.csp' => "default-src 'self'"]);
        app()->forgetScopedInstances();
        $this->get('/test')->assertHeader('Content-Security-Policy', "default-src 'self'");

        app(Settings::class)->save(['headers.csp_report_only' => true]);
        app()->forgetScopedInstances();
        $this->get('/test')
            ->assertHeader('Content-Security-Policy-Report-Only', "default-src 'self'")
            ->assertHeaderMissing('Content-Security-Policy');
    }

    public function test_headers_can_be_disabled(): void
    {
        app(Settings::class)->save(['headers.enabled' => false]);

        $this->get('/test')->assertHeaderMissing('X-Content-Type-Options');
    }
}
