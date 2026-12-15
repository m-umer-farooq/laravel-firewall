<?php

namespace Shieldwall\Firewall\Guards;

use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Shieldwall\Firewall\Support\Honeypot;
use Shieldwall\Firewall\Support\Settings;
use Shieldwall\Firewall\Support\Violation;
use Throwable;

/**
 * Honeypots:
 *  - trap URLs that no real visitor ever requests: instant ban;
 *  - a hidden form field (@firewallHoneypot) that only bots fill in, plus a
 *    signed timestamp that catches forms submitted faster than a human can.
 */
class HoneypotGuard implements Guard
{
    public function key(): string
    {
        return 'honeypot';
    }

    public function label(): string
    {
        return 'Honeypot traps';
    }

    public function check(Request $request, Settings $settings): ?Violation
    {
        $path = ltrim(strtolower(rawurldecode($request->getPathInfo())), '/');

        foreach ((array) $settings->get('guards.honeypot.paths', []) as $trap) {
            $trap = ltrim(strtolower(trim((string) $trap)), '/');

            if ($trap !== '' && Str::is($trap, $path)) {
                return new Violation(
                    type: 'honeypot',
                    description: "Trap URL requested ({$trap})",
                    field: '(path)',
                    payload: Str::limit($path, 500),
                    instantBan: (bool) $settings->get('guards.honeypot.ban_on_trap', true),
                );
            }
        }

        if ($request->isMethodSafe()) {
            return null;
        }

        return static::checkForm($request, $settings, false);
    }

    /**
     * Validate the hidden form fields. With $required (the firewall.honeypot
     * route middleware) a submission without them is rejected too.
     */
    public static function checkForm(Request $request, Settings $settings, bool $required): ?Violation
    {
        $field = Honeypot::field();
        $timeField = Honeypot::timeField();

        $value = $request->input($field);

        if ($value !== null && $value !== '') {
            return new Violation('honeypot', 'Hidden honeypot field was filled in', $field, Str::limit(is_scalar($value) ? (string) $value : json_encode($value), 500));
        }

        $stamp = $request->input($timeField);

        if ($stamp === null) {
            return $required && ! $request->has($field)
                ? new Violation('honeypot', 'Form submitted without the honeypot fields', $field)
                : null;
        }

        try {
            $renderedAt = (int) decrypt((string) $stamp);
        } catch (Throwable) {
            return new Violation('honeypot', 'Tampered honeypot timestamp', $timeField, Str::limit((string) $stamp, 200));
        }

        $min = (int) $settings->get('guards.honeypot.min_seconds', 2);
        $elapsed = time() - $renderedAt;

        if ($min > 0 && $elapsed < $min) {
            return new Violation('honeypot', "Form submitted {$elapsed}s after it was rendered (minimum {$min}s)", $timeField);
        }

        return null;
    }
}
