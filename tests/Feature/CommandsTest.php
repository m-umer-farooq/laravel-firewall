<?php

namespace Shieldwall\Firewall\Tests\Feature;

use Shieldwall\Firewall\Models\FirewallIp;
use Shieldwall\Firewall\Models\FirewallLog;
use Shieldwall\Firewall\Tests\TestCase;

class CommandsTest extends TestCase
{
    public function test_block_and_unblock(): void
    {
        $this->artisan('firewall:block', ['ip' => '203.0.113.20', '--minutes' => 30, '--reason' => 'abuse'])->assertSuccessful();

        $rule = FirewallIp::sole();
        $this->assertSame('console', $rule->source);
        $this->assertSame('abuse', $rule->reason);
        $this->assertNotNull($rule->expires_at);

        $this->artisan('firewall:block', ['ip' => 'nope'])->assertFailed();

        $this->artisan('firewall:unblock', ['ip' => '203.0.113.20'])->assertSuccessful()->expectsOutputToContain('removed');
        $this->assertSame(0, FirewallIp::count());
    }

    public function test_whitelist(): void
    {
        $this->artisan('firewall:whitelist', ['ip' => '192.0.2.0/24'])->assertSuccessful();
        $this->assertSame('whitelist', FirewallIp::sole()->type);

        $this->artisan('firewall:whitelist', ['ip' => '192.0.2.0/24', '--remove' => true])->assertSuccessful();
        $this->assertSame(0, FirewallIp::count());
    }

    public function test_status(): void
    {
        FirewallIp::create(['ip' => '203.0.113.1', 'type' => 'blacklist']);

        $this->artisan('firewall:status')->assertSuccessful()->expectsOutputToContain('203.0.113.1');
    }

    public function test_prune(): void
    {
        FirewallLog::create(['ip' => '1.1.1.1', 'type' => 'xss', 'method' => 'GET', 'url' => '/', 'created_at' => now()->subDays(40)]);
        FirewallLog::create(['ip' => '1.1.1.1', 'type' => 'xss', 'method' => 'GET', 'url' => '/', 'created_at' => now()]);
        FirewallIp::create(['ip' => '2.2.2.2', 'type' => 'blacklist', 'expires_at' => now()->subDays(40)]);
        FirewallIp::create(['ip' => '3.3.3.3', 'type' => 'blacklist']);
        FirewallIp::create(['ip' => '4.4.4.4', 'type' => 'blacklist', 'expires_at' => now()->subHour(), 'strikes' => 1]);

        $this->artisan('firewall:prune')->assertSuccessful();

        $this->assertSame(1, FirewallLog::count());
        // Recently expired bans are kept so repeat offenders still escalate.
        $this->assertSame(['3.3.3.3', '4.4.4.4'], FirewallIp::orderBy('ip')->pluck('ip')->all());
    }

    public function test_reset_settings(): void
    {
        app(\Shieldwall\Firewall\Support\Settings::class)->save(['mode' => 'monitor', 'admin.allowed_ips' => ['10.9.9.9']]);

        $this->artisan('firewall:reset-settings', ['key' => 'admin.allowed_ips', '--force' => true])->assertSuccessful();
        $this->assertSame(['mode'], \Shieldwall\Firewall\Models\FirewallSetting::pluck('key')->all());

        $this->artisan('firewall:reset-settings', ['key' => 'nope', '--force' => true])->assertFailed();

        $this->artisan('firewall:reset-settings', ['--force' => true])->assertSuccessful();
        $this->assertSame(0, \Shieldwall\Firewall\Models\FirewallSetting::count());
    }

    public function test_install(): void
    {
        $this->artisan('firewall:install', ['--no-migrate' => true])->assertSuccessful();

        $this->assertFileExists(config_path('firewall.php'));
        @unlink(config_path('firewall.php'));
    }
}
