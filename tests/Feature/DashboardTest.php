<?php

namespace Shieldwall\Firewall\Tests\Feature;

use Illuminate\Auth\GenericUser;
use Shieldwall\Firewall\Models\FirewallIp;
use Shieldwall\Firewall\Models\FirewallLog;
use Shieldwall\Firewall\Models\FirewallSetting;
use Shieldwall\Firewall\Support\Settings;
use Shieldwall\Firewall\Tests\TestCase;

class DashboardTest extends TestCase
{
    public function test_guests_are_redirected_or_denied(): void
    {
        $response = $this->get('/firewall');

        $this->assertContains($response->status(), [302, 401, 403, 500]);
        $this->assertNotSame(200, $response->status());
    }

    public function test_default_gate_denies_outside_local_environment(): void
    {
        $this->actingAs(new GenericUser(['id' => 1]))->get('/firewall')->assertForbidden();
    }

    public function test_pages_render(): void
    {
        $this->seedLogs();

        $this->actingAsAdmin();

        $this->get('/firewall')->assertOk()->assertSee('Overview')->assertSee('203.0.113.5')->assertSee('SQL injection');
        $this->get('/firewall/settings')->assertOk()->assertSee('Attack detection')->assertSee('Save settings');
        $this->get('/firewall/ips')->assertOk()->assertSee('Add a rule');
        $this->get('/firewall/ips?type=whitelist')->assertOk();
        $this->get('/firewall/logs')->assertOk()->assertSee('203.0.113.5');
        $this->get('/firewall/logs?type=sqli&blocked=1&ip=203')->assertOk()->assertSee('203.0.113.5');
        $this->get('/firewall/logs/'.FirewallLog::first()->id)->assertOk()->assertSee('Matched payload');
    }

    public function test_overview_shows_status_trends_and_blocked_split(): void
    {
        $this->seedLogs();
        FirewallLog::create([
            'ip' => '198.51.100.9', 'type' => 'xss', 'blocked' => false, 'method' => 'GET',
            'url' => 'http://localhost/test', 'description' => 'Logged only', 'created_at' => now(),
        ]);
        FirewallLog::create([
            'ip' => '198.51.100.9', 'type' => 'xss', 'blocked' => true, 'method' => 'GET',
            'url' => 'http://localhost/test', 'description' => 'Yesterday', 'created_at' => now()->subHours(30),
        ]);

        $this->actingAsAdmin();

        $response = $this->get('/firewall')->assertOk()
            ->assertSee('Your application is protected')
            ->assertSee('Protection coverage')
            ->assertSee('data-theme-choice="dark"', false)
            ->assertSee('67% of events blocked') // 2 of the 3 events in the last 24h
            ->assertSee('200%'); // 3 events today vs 1 in the previous 24h

        $this->assertSame(2, $response->viewData('dailyBlocked')[now()->toDateString()]);
        $this->assertSame(3, $response->viewData('daily')[now()->toDateString()]);
    }

    public function test_overview_reflects_monitor_mode(): void
    {
        app(Settings::class)->save(['mode' => 'monitor']);

        $this->actingAsAdmin();

        $this->get('/firewall')->assertOk()->assertSee('Monitor mode: attacks are logged, not blocked');
    }

    public function test_settings_can_be_updated(): void
    {
        $this->actingAsAdmin();

        $payload = $this->settingsPayload([
            'mode' => 'monitor',
            'guards' => ['xss' => ['enabled' => '0'], 'rate_limit' => ['max_requests' => '50'], 'country' => ['countries' => "ru, kp\nCN"]],
            'inputs' => ['except' => "password\n*_html"],
        ]);

        $this->put('/firewall/settings', $payload)->assertRedirect('/firewall/settings')->assertSessionHas('firewall.status');

        app()->forgetScopedInstances();
        $settings = app(Settings::class);

        $this->assertSame('monitor', $settings->get('mode'));
        $this->assertFalse($settings->get('guards.xss.enabled'));
        $this->assertSame(50, $settings->get('guards.rate_limit.max_requests'));
        $this->assertSame(['RU', 'KP', 'CN'], $settings->get('guards.country.countries'));
        $this->assertSame(['password', '*_html'], $settings->get('inputs.except'));

        // Unchanged values are not stored as overrides.
        $this->assertNull(FirewallSetting::where('key', 'guards.sqli.enabled')->first());
        $this->assertNotNull(FirewallSetting::where('key', 'mode')->first());
    }

    public function test_settings_validation(): void
    {
        $this->actingAsAdmin();

        $this->put('/firewall/settings', $this->settingsPayload(['mode' => 'yolo']))->assertSessionHasErrors('s.mode');
        $this->put('/firewall/settings', $this->settingsPayload(['response' => ['status' => '200']]))->assertSessionHasErrors('s.response.status');
        $this->put('/firewall/settings', $this->settingsPayload(['guards' => ['country' => ['countries' => 'Germany']]]))->assertSessionHasErrors('s.guards.country.countries');

        $this->assertSame(0, FirewallSetting::count());
    }

    public function test_new_settings_are_validated(): void
    {
        $this->actingAsAdmin();

        $this->put('/firewall/settings', $this->settingsPayload(['guards' => ['rate_limit' => ['rules' => 'api/* lots 60']]]))
            ->assertSessionHasErrors('s.guards.rate_limit.rules');
        $this->put('/firewall/settings', $this->settingsPayload(['notifications' => ['mail' => 'not-an-email']]))
            ->assertSessionHasErrors('s.notifications.mail');
        $this->put('/firewall/settings', $this->settingsPayload(['notifications' => ['webhook_url' => 'http://insecure.example/hook']]))
            ->assertSessionHasErrors('s.notifications.webhook_url');

        // An allowlist that excludes the admin's own IP is refused.
        $this->fromIp('192.0.2.50')
            ->put('/firewall/settings', $this->settingsPayload(['admin' => ['allowed_ips' => '10.0.0.0/8']]))
            ->assertSessionHasErrors('s.admin.allowed_ips');

        $this->assertSame(0, FirewallSetting::count());

        $this->fromIp('10.2.3.4')
            ->put('/firewall/settings', $this->settingsPayload(['admin' => ['allowed_ips' => '10.0.0.0/8'], 'guards' => ['rate_limit' => ['rules' => "api/* 60 60\nlogin 5 60"]]]))
            ->assertSessionHasNoErrors();

        app()->forgetScopedInstances();
        $this->assertSame(['10.0.0.0/8'], app(Settings::class)->get('admin.allowed_ips'));
        $this->assertSame(['api/* 60 60', 'login 5 60'], app(Settings::class)->get('guards.rate_limit.rules'));
    }

    public function test_settings_page_shows_new_sections(): void
    {
        $this->actingAsAdmin();

        $this->get('/firewall/settings')->assertOk()
            ->assertSee('CSRF protection')->assertSee('Intrusion detection')->assertSee('Admin access')
            ->assertSee('Notifications')->assertSee('Public endpoint &amp; API limits', false);
    }

    public function test_settings_can_be_reset(): void
    {
        $this->actingAsAdmin();
        app(Settings::class)->save(['mode' => 'monitor']);

        $this->post('/firewall/settings/reset')->assertRedirect('/firewall/settings');

        $this->assertSame(0, FirewallSetting::count());
    }

    public function test_ip_rules_can_be_added_and_removed(): void
    {
        $this->actingAsAdmin();

        $this->post('/firewall/ips', ['ip' => '198.51.100.0/24', 'type' => 'blacklist', 'reason' => 'Scanner', 'minutes' => 60])
            ->assertRedirect()->assertSessionHas('firewall.status');

        $rule = FirewallIp::sole();
        $this->assertSame('198.51.100.0/24', $rule->ip);
        $this->assertNotNull($rule->expires_at);

        $this->post('/firewall/ips', ['ip' => 'not-an-ip', 'type' => 'blacklist'])->assertSessionHasErrors('ip');

        $this->delete('/firewall/ips/'.$rule->id)->assertRedirect();
        $this->assertSame(0, FirewallIp::count());
    }

    public function test_admin_cannot_blacklist_their_own_ip(): void
    {
        $this->actingAsAdmin();

        $this->fromIp('192.0.2.44')
            ->post('/firewall/ips', ['ip' => '192.0.2.0/24', 'type' => 'blacklist'])
            ->assertSessionHasErrors('ip');

        $this->assertSame(0, FirewallIp::count());
    }

    public function test_ip_can_be_blocked_from_a_log_entry(): void
    {
        $this->seedLogs();
        $this->actingAsAdmin();

        $log = FirewallLog::first();
        $this->post("/firewall/logs/{$log->id}/block", ['minutes' => 1440])->assertRedirect();

        $this->assertTrue(FirewallIp::where('ip', $log->ip)->where('type', 'blacklist')->exists());
    }

    public function test_logs_can_be_cleared(): void
    {
        $this->seedLogs();
        FirewallLog::query()->first()->update(['created_at' => now()->subDays(90)]);
        $this->actingAsAdmin();

        $this->delete('/firewall/logs', ['scope' => 'expired'])->assertRedirect('/firewall/logs');
        $this->assertSame(1, FirewallLog::count());

        $this->delete('/firewall/logs', ['scope' => 'all'])->assertRedirect('/firewall/logs');
        $this->assertSame(0, FirewallLog::count());
    }

    public function test_attack_patterns_in_dashboard_forms_are_not_blocked(): void
    {
        $this->actingAsAdmin();

        // e.g. a URL pattern or reason containing suspicious text.
        $this->post('/firewall/ips', ['ip' => '203.0.113.99', 'type' => 'blacklist', 'reason' => "tried ' OR 1=1--"])
            ->assertRedirect()->assertSessionHasNoErrors();
    }

    public function test_dashboard_path_is_configurable(): void
    {
        $this->assertSame(url('/firewall'), route('firewall.dashboard'));
    }

    protected function seedLogs(): void
    {
        foreach ([['203.0.113.5', 'sqli'], ['203.0.113.5', 'xss']] as [$ip, $type]) {
            FirewallLog::create([
                'ip' => $ip, 'type' => $type, 'blocked' => true, 'method' => 'GET',
                'url' => 'http://localhost/test?q=x', 'description' => 'Test '.$type,
                'field' => 'q', 'payload' => "1' OR '1'='1", 'created_at' => now(),
            ]);
        }
    }

    protected function settingsPayload(array $overrides = []): array
    {
        $settings = app(Settings::class);
        $values = [];

        foreach (Settings::SCHEMA as $key => $type) {
            $value = $settings->get($key);
            data_set($values, $key, match (true) {
                is_bool($value) => $value ? '1' : '0',
                is_array($value) => implode("\n", $value),
                default => (string) $value,
            });
        }

        return ['s' => array_replace_recursive($values, $overrides)];
    }
}
