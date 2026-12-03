<?php

namespace Shieldwall\Firewall\Tests\Feature;

use Illuminate\Auth\Events\Failed;
use Illuminate\Http\Request;
use Shieldwall\Firewall\Models\FirewallIp;
use Shieldwall\Firewall\Models\FirewallLog;
use Shieldwall\Firewall\Support\Settings;
use Shieldwall\Firewall\Tests\TestCase;

class BruteForceTest extends TestCase
{
    protected function failLogin(string $ip): void
    {
        $this->app->instance('request', Request::create('/login', 'POST', server: ['REMOTE_ADDR' => $ip]));

        event(new Failed('web', null, ['email' => 'victim@example.com', 'password' => 'secret-guess']));
    }

    public function test_ip_is_blocked_after_too_many_failed_logins(): void
    {
        app(Settings::class)->save(['guards.login.max_attempts' => 3]);

        $this->failLogin('203.0.113.80');
        $this->failLogin('203.0.113.80');
        $this->assertSame(0, FirewallIp::count());

        $this->failLogin('203.0.113.80');

        $rule = FirewallIp::sole();
        $this->assertSame('203.0.113.80', $rule->ip);
        $this->assertSame('blacklist', $rule->type);

        $log = FirewallLog::sole();
        $this->assertSame('login', $log->type);
        $this->assertStringContainsString('victim@example.com', $log->payload);
        $this->assertStringNotContainsString('secret-guess', $log->payload, 'Passwords must never be logged');

        app()->forgetScopedInstances();
        $this->fromIp('203.0.113.80')->get('/test')->assertForbidden();
    }

    public function test_whitelisted_ips_are_never_blocked_for_failed_logins(): void
    {
        app(Settings::class)->save(['guards.login.max_attempts' => 1]);
        app(\Shieldwall\Firewall\Firewall::class)->whitelist('203.0.113.81');

        $this->failLogin('203.0.113.81');

        $this->assertSame(0, FirewallIp::blacklist()->count());
    }

    public function test_can_be_disabled(): void
    {
        app(Settings::class)->save(['guards.login.enabled' => false, 'guards.login.max_attempts' => 1]);

        $this->failLogin('203.0.113.82');

        $this->assertSame(0, FirewallIp::count());
    }
}
