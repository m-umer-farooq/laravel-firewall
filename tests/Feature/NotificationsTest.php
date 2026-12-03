<?php

namespace Shieldwall\Firewall\Tests\Feature;

use Illuminate\Notifications\AnonymousNotifiable;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Notification;
use Shieldwall\Firewall\Firewall;
use Shieldwall\Firewall\Notifications\SecurityAlert;
use Shieldwall\Firewall\Support\Settings;
use Shieldwall\Firewall\Tests\TestCase;

class NotificationsTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        Notification::fake();
        Http::fake(['hooks.example.com/*' => Http::response('ok')]);

        app(Settings::class)->save([
            'notifications.enabled' => true,
            'notifications.mail' => ['security@example.com'],
            'notifications.webhook_url' => 'https://hooks.example.com/abc',
        ]);
    }

    public function test_auto_block_sends_mail_and_webhook(): void
    {
        app(Firewall::class)->autoBlock('203.0.113.40', 'Scanner');

        Notification::assertSentTo(new AnonymousNotifiable, SecurityAlert::class, function (SecurityAlert $n, $channels, $notifiable) {
            return $notifiable->routes['mail'] === ['security@example.com'] && str_contains($n->subject, '203.0.113.40');
        });

        Http::assertSent(fn ($request) => $request->url() === 'https://hooks.example.com/abc'
            && str_contains($request['text'], '203.0.113.40')
            && $request['content'] === $request['text']);
    }

    public function test_alerts_are_throttled_per_ip(): void
    {
        $firewall = app(Firewall::class);
        $firewall->autoBlock('203.0.113.41', 'one');
        $firewall->autoBlock('203.0.113.41', 'two');
        $firewall->autoBlock('203.0.113.42', 'other ip');

        Notification::assertSentTimes(SecurityAlert::class, 2);
    }

    public function test_manual_blocks_do_not_notify(): void
    {
        app(Firewall::class)->block('203.0.113.43');

        Notification::assertNothingSent();
        Http::assertNothingSent();
    }

    public function test_attack_alerts_are_opt_in(): void
    {
        $this->get('/test?q='.urlencode('<script>x</script>'))->assertForbidden();
        Notification::assertNothingSent();

        app(Settings::class)->save(['notifications.on_attack' => true]);
        app()->forgetScopedInstances();

        $this->get('/test?q='.urlencode("1' OR '1'='1"))->assertForbidden();
        Notification::assertSentTimes(SecurityAlert::class, 1);
    }

    public function test_disabled_notifications_send_nothing(): void
    {
        app(Settings::class)->save(['notifications.enabled' => false]);
        app()->forgetScopedInstances();

        app(Firewall::class)->autoBlock('203.0.113.44', 'x');

        Notification::assertNothingSent();
        Http::assertNothingSent();
    }

    public function test_broken_webhook_never_breaks_the_request(): void
    {
        Http::fake(['*' => Http::response('down', 500)]);
        app(Settings::class)->save(['notifications.on_attack' => true, 'notifications.mail' => []]);
        app()->forgetScopedInstances();

        $this->get('/test?q='.urlencode('<script>x</script>'))->assertForbidden();
    }

    public function test_test_notification_button(): void
    {
        $this->actingAsAdmin();

        $this->post('/firewall/settings/test-notification')->assertRedirect()->assertSessionHas('firewall.status');

        Notification::assertSentTimes(SecurityAlert::class, 1);
        Http::assertSentCount(1);
    }
}
