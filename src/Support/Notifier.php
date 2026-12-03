<?php

namespace Shieldwall\Firewall\Support;

use Illuminate\Support\Facades\Notification;
use Shieldwall\Firewall\Jobs\SendWebhookAlert;
use Shieldwall\Firewall\Notifications\SecurityAlert;
use Throwable;

/**
 * Sends security alerts by e-mail and webhook, throttled per key.
 */
class Notifier
{
    public function __construct(protected Settings $settings) {}

    public function enabled(): bool
    {
        return $this->settings->enabled('notifications.enabled')
            && ($this->recipients() !== [] || $this->webhookUrl() !== null);
    }

    /**
     * @param  array<string, string|null>  $details
     * @param  string|null  $throttleKey  alerts with the same key are sent at most once per throttle window
     */
    public function send(string $subject, string $summary, array $details = [], ?string $throttleKey = null, bool $now = false): bool
    {
        if (! $now && ! $this->enabled()) {
            return false;
        }

        if ($throttleKey !== null && ! $now && ! $this->passesThrottle($throttleKey)) {
            return false;
        }

        $dashboard = config('firewall.dashboard.enabled', true) ? $this->dashboardUrl() : null;

        if ($recipients = $this->recipients()) {
            $alert = new SecurityAlert($subject, $summary, $details, $dashboard);
            $route = Notification::route('mail', $recipients);
            $now ? $route->notifyNow($alert) : $route->notify($alert);
        }

        if ($url = $this->webhookUrl()) {
            $lines = collect($details)->filter(fn ($v) => $v !== null && $v !== '')
                ->map(fn ($v, $k) => "• {$k}: {$v}")->implode("\n");
            $text = "🛡️ *{$subject}*\n{$summary}".($lines !== '' ? "\n{$lines}" : '');

            $job = new SendWebhookAlert($url, [
                'text' => $text,
                'content' => $text,
                'subject' => $subject,
                'summary' => $summary,
                'details' => $details,
                'app' => config('app.name'),
                'dashboard' => $dashboard,
            ]);

            $now ? dispatch_sync($job) : dispatch($job);
        }

        return true;
    }

    /**
     * @return array<int, string>
     */
    public function recipients(): array
    {
        return array_values(array_filter(
            (array) $this->settings->get('notifications.mail', []),
            fn ($email) => filter_var($email, FILTER_VALIDATE_EMAIL),
        ));
    }

    public function webhookUrl(): ?string
    {
        $url = trim((string) $this->settings->get('notifications.webhook_url', ''));

        return filter_var($url, FILTER_VALIDATE_URL) && str_starts_with($url, 'https://') ? $url : null;
    }

    protected function passesThrottle(string $key): bool
    {
        $minutes = (int) $this->settings->get('notifications.throttle_minutes', 15);

        if ($minutes <= 0) {
            return true;
        }

        try {
            return CacheStore::store()->add(CacheStore::key('notify:'.sha1($key)), true, $minutes * 60);
        } catch (Throwable) {
            return true;
        }
    }

    protected function dashboardUrl(): ?string
    {
        try {
            return route('firewall.dashboard');
        } catch (Throwable) {
            return null;
        }
    }
}
