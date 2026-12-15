<?php

namespace Shieldwall\Firewall\Tests\Feature;

use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\GenericUser;
use Illuminate\Http\Request;
use Shieldwall\Firewall\Models\FirewallIp;
use Shieldwall\Firewall\Models\FirewallLog;
use Shieldwall\Firewall\Support\Settings;
use Shieldwall\Firewall\Tests\TestCase;

class AccountLockoutTest extends TestCase
{
    protected function failLogin(string $ip, string $email = 'victim@example.com'): void
    {
        $this->app->instance('request', Request::create('/login', 'POST', ['email' => $email], server: ['REMOTE_ADDR' => $ip]));

        event(new Failed('web', null, ['email' => $email, 'password' => 'guess']));
    }

    public function test_account_is_locked_after_failures_from_many_ips(): void
    {
        app(Settings::class)->save(['guards.account_lockout.max_attempts' => 3, 'guards.login.max_attempts' => 100]);

        // A botnet: every attempt from a different IP.
        $this->failLogin('203.0.113.1');
        $this->failLogin('203.0.113.2');
        $this->failLogin('203.0.113.3');

        $this->assertSame(0, FirewallIp::count(), 'No IP is banned');
        $log = FirewallLog::sole();
        $this->assertSame('account_lockout', $log->type);
        $this->assertSame('victim@example.com', $log->payload);

        app()->forgetScopedInstances();
        $this->fromIp('203.0.113.4')->post('/login', ['email' => 'Victim@Example.com', 'password' => 'x'])
            ->assertStatus(429)
            ->assertHeader('Retry-After');

        // Other accounts and other pages are unaffected.
        $this->fromIp('203.0.113.4')->post('/login', ['email' => 'someone@example.com', 'password' => 'x'])->assertOk();
        $this->fromIp('203.0.113.4')->post('/test', ['email' => 'victim@example.com'])->assertOk();
    }

    public function test_successful_login_resets_the_counter(): void
    {
        app(Settings::class)->save(['guards.account_lockout.max_attempts' => 3]);

        $this->failLogin('203.0.113.1');
        $this->failLogin('203.0.113.1');

        $this->app->instance('request', Request::create('/login', 'POST', ['email' => 'victim@example.com']));
        event(new Login('web', new GenericUser(['id' => 1]), false));

        $this->failLogin('203.0.113.1');
        $this->failLogin('203.0.113.1');

        $this->assertSame(0, FirewallLog::where('type', 'account_lockout')->count());
    }

    public function test_unlock_command(): void
    {
        app(Settings::class)->save(['guards.account_lockout.max_attempts' => 1]);
        $this->failLogin('203.0.113.1');

        app()->forgetScopedInstances();
        $this->post('/login', ['email' => 'victim@example.com'])->assertStatus(429);

        $this->artisan('firewall:unlock-account', ['identifier' => 'victim@example.com'])->assertSuccessful();

        app()->forgetScopedInstances();
        $this->post('/login', ['email' => 'victim@example.com'])->assertOk();
    }

    public function test_can_be_disabled(): void
    {
        app(Settings::class)->save(['guards.account_lockout.enabled' => false, 'guards.account_lockout.max_attempts' => 1]);
        $this->failLogin('203.0.113.1');

        app()->forgetScopedInstances();
        $this->post('/login', ['email' => 'victim@example.com'])->assertOk();
        $this->assertSame(0, FirewallLog::where('type', 'account_lockout')->count());
    }
}
