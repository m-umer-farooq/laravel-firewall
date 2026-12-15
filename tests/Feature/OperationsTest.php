<?php

namespace Shieldwall\Firewall\Tests\Feature;

use Illuminate\Http\Client\Request as HttpRequest;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Http;
use Shieldwall\Firewall\Firewall;
use Shieldwall\Firewall\Models\FirewallIp;
use Shieldwall\Firewall\Models\FirewallLog;
use Shieldwall\Firewall\Support\Cloudflare;
use Shieldwall\Firewall\Support\Settings;
use Shieldwall\Firewall\Tests\TestCase;

class OperationsTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('firewall.metrics.enabled', true);
        $app['config']->set('firewall.metrics.token', 'secret-token');
    }

    /* ---------------- Prometheus metrics ---------------- */

    public function test_metrics_require_the_token(): void
    {
        $this->get('/firewall-metrics')->assertNotFound();
        $this->withToken('wrong')->get('/firewall-metrics')->assertNotFound();
    }

    public function test_metrics_output(): void
    {
        $this->get('/test?q='.urlencode('<script>alert(1)</script>'))->assertForbidden();
        $this->get('/test?q='.urlencode('<script>alert(2)</script>'))->assertForbidden();
        app(Firewall::class)->block('198.51.100.1');

        $body = $this->withToken('secret-token')->get('/firewall-metrics')
            ->assertOk()
            ->assertHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8')
            ->getContent();

        $this->assertStringContainsString('firewall_up{mode="block"} 1', $body);
        $this->assertStringContainsString('firewall_events_total{type="xss",action="blocked"} 2', $body);
        $this->assertStringContainsString('firewall_events_last_24h{type="xss"} 2', $body);
        $this->assertStringContainsString('firewall_ip_rules{list="blacklist",source="manual"} 1', $body);
        $this->assertStringContainsString('# TYPE firewall_events_total counter', $body);
    }

    public function test_metrics_allowed_ips(): void
    {
        config(['firewall.metrics.allowed_ips' => ['10.0.0.0/8']]);

        $this->fromIp('10.1.2.3')->get('/firewall-metrics')->assertOk();
        $this->fromIp('11.1.2.3')->get('/firewall-metrics')->assertNotFound();
    }

    /* ---------------- Export / import ---------------- */

    public function test_export_and_import_round_trip(): void
    {
        $firewall = app(Firewall::class);
        $firewall->block('198.51.100.0/24', 'Bad range');
        $firewall->whitelist('192.0.2.10', 'Office');
        $firewall->block('198.51.100.99', 'Expired', minutes: 1);
        $this->travel(2)->minutes();
        app(Settings::class)->save(['guards.sqli.enabled' => false]);

        $path = sys_get_temp_dir().'/firewall-export-'.uniqid().'.json';
        $this->artisan('firewall:export', ['path' => $path])->assertSuccessful();

        $data = json_decode(file_get_contents($path), true);
        $this->assertSame('shieldwall-firewall', $data['format']);
        $this->assertCount(2, $data['ips'], 'Expired rules are not exported');
        $this->assertFalse($data['settings']['guards.sqli.enabled']);

        FirewallIp::query()->delete();
        app(Settings::class)->reset();

        $this->artisan('firewall:import', ['path' => $path])->assertSuccessful();

        $this->assertSame(['192.0.2.10', '198.51.100.0/24'], FirewallIp::orderBy('ip')->pluck('ip')->all());
        $this->assertSame('import', FirewallIp::first()->source);
        app()->forgetScopedInstances();
        $this->assertFalse(app(Settings::class)->get('guards.sqli.enabled'));

        @unlink($path);
    }

    public function test_import_rejects_foreign_files_and_skips_invalid_ips(): void
    {
        $path = sys_get_temp_dir().'/firewall-bad-'.uniqid().'.json';

        file_put_contents($path, json_encode(['ips' => []]));
        $this->artisan('firewall:import', ['path' => $path])->assertFailed();

        file_put_contents($path, json_encode(['format' => 'shieldwall-firewall', 'ips' => [
            ['ip' => '203.0.113.9', 'type' => 'blacklist'],
            ['ip' => 'nonsense', 'type' => 'blacklist'],
            ['ip' => '203.0.113.10', 'type' => 'graylist'],
        ]]));
        $this->artisan('firewall:import', ['path' => $path])->assertSuccessful();

        $this->assertSame(['203.0.113.9'], FirewallIp::pluck('ip')->all());

        @unlink($path);
    }

    public function test_dashboard_export_and_import(): void
    {
        $this->actingAsAdmin();
        app(Firewall::class)->block('198.51.100.7', 'Spam');

        $json = $this->get('/firewall/ips/export')->assertOk()->assertHeader('Content-Disposition')->json();
        $this->assertSame('198.51.100.7', $json['ips'][0]['ip']);

        FirewallIp::query()->delete();

        $file = UploadedFile::fake()->createWithContent('rules.json', json_encode($json));
        $this->post('/firewall/ips/import', ['file' => $file])->assertRedirect()->assertSessionHas('firewall.status');

        $this->assertSame(['198.51.100.7'], FirewallIp::pluck('ip')->all());
    }

    /* ---------------- CSV export ---------------- */

    public function test_events_csv_export_with_filters(): void
    {
        $this->fromIp('203.0.113.5')->get('/test?q='.urlencode("' OR '1'='1"))->assertForbidden();
        $this->fromIp('203.0.113.6')->get('/test?q='.urlencode('=HYPERLINK("http://evil")<script>x</script>'))->assertForbidden();

        $this->actingAsAdmin();

        $csv = $this->get('/firewall/logs/export')->assertOk()->streamedContent();
        $this->assertStringStartsWith('id,created_at,ip,country,type', $csv);
        $this->assertStringContainsString('203.0.113.5', $csv);
        $this->assertStringContainsString("'=HYPERLINK", $csv, 'Formulas are neutralized');

        $filtered = $this->get('/firewall/logs/export?type=sqli')->streamedContent();
        $this->assertStringContainsString('203.0.113.5', $filtered);
        $this->assertStringNotContainsString('203.0.113.6', $filtered);
    }

    /* ---------------- Cloudflare ---------------- */

    protected function configureCloudflare(): void
    {
        config([
            'firewall.cloudflare.enabled' => true,
            'firewall.cloudflare.api_token' => 'cf-token',
            'firewall.cloudflare.zone_id' => 'zone123',
            'firewall.cloudflare.sync_on_block' => false,
        ]);
    }

    public function test_cloudflare_targets(): void
    {
        $this->assertSame(['target' => 'ip', 'value' => '203.0.113.5'], Cloudflare::target('203.0.113.5'));
        $this->assertSame(['target' => 'ip6', 'value' => '2001:db8::1'], Cloudflare::target('2001:DB8::1'));
        $this->assertSame(['target' => 'ip_range', 'value' => '203.0.113.0/24'], Cloudflare::target('203.0.113.77/24'));
        $this->assertSame(['target' => 'ip_range', 'value' => '203.0.113.0/24'], Cloudflare::target('203.0.113.*'));
        $this->assertSame(['target' => 'ip_range', 'value' => '203.0.0.0/16'], Cloudflare::target('203.0.*.*'));
        $this->assertSame(['target' => 'ip_range', 'value' => '2001:db8::/48'], Cloudflare::target('2001:db8::/48'));
        $this->assertNull(Cloudflare::target('203.0.113.0/25'));
        $this->assertNull(Cloudflare::target('10.0.0.0/8'));
    }

    public function test_cloudflare_sync_reconciles_managed_rules(): void
    {
        $this->configureCloudflare();

        $firewall = app(Firewall::class);
        $firewall->block('203.0.113.5', 'Scanner');
        $firewall->block('198.51.100.0/24', 'Range');
        $firewall->block('10.0.0.0/8', 'Unsupported');

        Http::fake([
            'api.cloudflare.com/client/v4/zones/zone123/firewall/access_rules/rules?*' => Http::response([
                'success' => true,
                'result' => [
                    ['id' => 'r1', 'notes' => '[shieldwall] Scanner', 'configuration' => ['target' => 'ip', 'value' => '203.0.113.5']],
                    ['id' => 'r2', 'notes' => '[shieldwall] old', 'configuration' => ['target' => 'ip', 'value' => '192.0.2.1']],
                    ['id' => 'r3', 'notes' => 'added by hand', 'configuration' => ['target' => 'ip', 'value' => '192.0.2.2']],
                ],
                'result_info' => ['page' => 1, 'total_pages' => 1],
            ]),
            'api.cloudflare.com/*' => Http::response(['success' => true, 'result' => ['id' => 'new']]),
        ]);

        $this->artisan('firewall:cloudflare-sync')
            ->expectsOutputToContain('1 created, 1 removed, 1 unchanged')
            ->assertSuccessful();

        Http::assertSent(fn (HttpRequest $r) => $r->method() === 'DELETE' && str_ends_with($r->url(), '/rules/r2'));
        Http::assertNotSent(fn (HttpRequest $r) => $r->method() === 'DELETE' && str_ends_with($r->url(), '/rules/r3'));
        Http::assertSent(fn (HttpRequest $r) => $r->method() === 'POST'
            && $r['configuration'] === ['target' => 'ip_range', 'value' => '198.51.100.0/24']
            && $r['mode'] === 'block'
            && str_starts_with($r['notes'], '[shieldwall]')
            && $r->hasHeader('Authorization', 'Bearer cf-token'));
    }

    public function test_new_blocks_are_pushed_to_cloudflare(): void
    {
        $this->configureCloudflare();
        config(['firewall.cloudflare.sync_on_block' => true]);
        Http::fake(['api.cloudflare.com/*' => Http::response(['success' => true])]);

        app(Firewall::class)->block('203.0.113.66', 'Manual');

        Http::assertSent(fn (HttpRequest $r) => $r->method() === 'POST' && $r['configuration']['value'] === '203.0.113.66');
    }

    public function test_cloudflare_sync_fails_cleanly_when_not_configured(): void
    {
        $this->artisan('firewall:cloudflare-sync')->assertFailed();
    }

    /* ---------------- Dashboard ---------------- */

    public function test_settings_page_shows_new_sections_and_saves_them(): void
    {
        $this->actingAsAdmin();

        $this->get('/firewall/settings')->assertOk()
            ->assertSee('Honeypots')->assertSee('Threat intelligence feeds')->assertSee('Browser challenge')
            ->assertSee('Security headers')->assertSee('Account lockout')->assertSee('@firewallHoneypot', false);

        $form = collect(Settings::SCHEMA)->mapWithKeys(fn ($type, $key) => [$key => app(Settings::class)->get($key)])->all();
        $form = array_map(fn ($v) => is_array($v) ? implode("\n", $v) : $v, $form);
        $form['challenge.guards'] = "threat_intel\nnot_a_guard";

        $this->put('/firewall/settings', ['s' => \Illuminate\Support\Arr::undot($form)])->assertSessionHasErrors('s.challenge.guards');

        $form['challenge.guards'] = "threat_intel\nbots";
        $form['headers.csp'] = "default-src 'self';\nimg-src 'self' data:";
        $this->put('/firewall/settings', ['s' => \Illuminate\Support\Arr::undot($form)])->assertSessionHasNoErrors();

        app()->forgetScopedInstances();
        $this->assertSame(['threat_intel', 'bots'], app(Settings::class)->get('challenge.guards'));
        $this->assertSame("default-src 'self'; img-src 'self' data:", app(Settings::class)->get('headers.csp'));
    }
}
