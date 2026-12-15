<?php

namespace Shieldwall\Firewall\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\Support\Arr;
use Illuminate\View\View;
use Shieldwall\Firewall\Guards\RateLimitGuard;
use Shieldwall\Firewall\Support\AdminAccess;
use Shieldwall\Firewall\Support\IpMatcher;
use Shieldwall\Firewall\Support\Notifier;
use Shieldwall\Firewall\Support\Settings;
use Throwable;

class SettingsController extends Controller
{
    public function edit(Request $request, Settings $settings): View
    {
        return view('firewall::settings', [
            'settings' => $settings,
            'overridden' => array_keys($settings->overrides()),
            'staticAdminIps' => (array) config('firewall.admin.static_ips', []),
            'currentIp' => $request->ip(),
            'geoipConfigured' => (string) config('firewall.guards.country.maxmind_database') !== '',
            'feeds' => app(\Shieldwall\Firewall\Support\ThreatFeeds::class)->status(),
        ]);
    }

    public function update(Request $request, Settings $settings): RedirectResponse
    {
        $rules = [];

        foreach (Settings::SCHEMA as $key => $type) {
            [$kind, $args] = array_pad(explode(':', $type, 2), 2, null);

            $rules['s.'.$key] = match ($kind) {
                'bool' => ['nullable', 'boolean'],
                'int' => ['required', 'integer', 'between:'.$args],
                'in' => ['required', 'in:'.$args],
                'list' => ['nullable', 'string', 'max:20000'],
                default => ['nullable', 'string', 'max:1000'],
            };
        }

        $rules['s.guards.country.header'] = ['required', 'string', 'max:100', 'regex:/^[A-Za-z0-9-]+$/'];
        $rules['s.notifications.webhook_url'] = ['nullable', 'url', 'starts_with:https://', 'max:1000'];
        $rules['s.headers.csp'] = ['nullable', 'string', 'max:8000'];

        $validated = $request->validate($rules, [], $this->attributeNames());

        $values = Arr::dot($validated['s'] ?? []);

        $countries = Settings::toList($values['guards.country.countries'] ?? '');
        foreach ($countries as $code) {
            if (! preg_match('/^[A-Za-z][A-Za-z0-9]$/', $code)) {
                return $this->fail('s.guards.country.countries', "\"{$code}\" is not a two-letter ISO country code.");
            }
        }
        $values['guards.country.countries'] = array_map('strtoupper', $countries);

        foreach (Settings::toList($values['guards.rate_limit.rules'] ?? '') as $line) {
            if (! RateLimitGuard::parseRule($line)) {
                return $this->fail('s.guards.rate_limit.rules', "Endpoint limit \"{$line}\" must look like: api/* 60 60 (path, max requests, seconds).");
            }
        }

        foreach (Settings::toList($values['notifications.mail'] ?? '') as $email) {
            if (! filter_var($email, FILTER_VALIDATE_EMAIL)) {
                return $this->fail('s.notifications.mail', "\"{$email}\" is not a valid e-mail address.");
            }
        }

        // Header values can't contain line breaks.
        if (isset($values['headers.csp'])) {
            $values['headers.csp'] = trim((string) preg_replace('/\s+/', ' ', (string) $values['headers.csp']));
        }

        $guardKeys = array_map(fn ($guard) => $guard->key(), app(\Shieldwall\Firewall\Firewall::class)->guards());
        foreach (Settings::toList($values['challenge.guards'] ?? '') as $key) {
            if (! in_array($key, $guardKeys, true)) {
                return $this->fail('s.challenge.guards', "\"{$key}\" is not a guard. Use one of: ".implode(', ', $guardKeys).'.');
            }
        }

        $adminIps = Settings::toList($values['admin.allowed_ips'] ?? '');
        foreach ($adminIps as $ip) {
            if (! IpMatcher::isValidRule($ip)) {
                return $this->fail('s.admin.allowed_ips', "\"{$ip}\" is not a valid IP, CIDR range or wildcard.");
            }
        }

        // Never let an admin save an allowlist that locks themselves out.
        $allRules = array_values(array_unique([...(array) config('firewall.admin.static_ips', []), ...$adminIps]));
        if (! app(AdminAccess::class)->allows($request->ip(), $allRules)) {
            return $this->fail('s.admin.allowed_ips', 'The admin allowlist must include your current IP ('.$request->ip().'), or you would be locked out.');
        }

        // Unchecked checkboxes are not submitted.
        foreach (Settings::SCHEMA as $key => $type) {
            if ($type === 'bool') {
                $values[$key] = (bool) ($values[$key] ?? false);
            }
        }

        $settings->save($values);

        return redirect()->route('firewall.settings')->with('firewall.status', 'Settings saved.');
    }

    public function testNotification(Notifier $notifier): RedirectResponse
    {
        if ($notifier->recipients() === [] && $notifier->webhookUrl() === null) {
            return back()->with('firewall.error', 'Add an e-mail address or an https:// webhook URL and save first.');
        }

        try {
            $notifier->send('Test notification', 'Firewall notifications are working.', ['Sent at' => now()->toDayDateTimeString()], now: true);
        } catch (Throwable $e) {
            return back()->with('firewall.error', 'Sending failed: '.$e->getMessage());
        }

        return back()->with('firewall.status', 'Test notification sent.');
    }

    protected function fail(string $field, string $message): RedirectResponse
    {
        return back()->withInput()->withErrors([$field => $message]);
    }

    public function reset(Settings $settings): RedirectResponse
    {
        $settings->reset();

        return redirect()->route('firewall.settings')->with('firewall.status', 'Settings reset to the defaults from config/firewall.php.');
    }

    protected function attributeNames(): array
    {
        return collect(Settings::SCHEMA)->keys()->mapWithKeys(fn ($key) => [
            's.'.$key => str_replace(['guards.', '_', '.'], ['', ' ', ' '], $key),
        ])->all();
    }
}
