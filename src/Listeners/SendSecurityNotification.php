<?php

namespace Shieldwall\Firewall\Listeners;

use Shieldwall\Firewall\Events\AttackDetected;
use Shieldwall\Firewall\Events\IpBlocked;
use Shieldwall\Firewall\Support\Labels;
use Shieldwall\Firewall\Support\Notifier;
use Shieldwall\Firewall\Support\Settings;
use Throwable;

class SendSecurityNotification
{
    /** Types too noisy to alert on individually. */
    protected const QUIET_TYPES = ['rate_limit', 'blacklist', 'csrf'];

    public function __construct(protected Notifier $notifier, protected Settings $settings) {}

    public function handleIpBlocked(IpBlocked $event): void
    {
        $rule = $event->rule;

        // Manual blocks are made by an admin who already knows.
        if ($rule->source !== 'auto' || ! $this->settings->enabled('notifications.on_ip_blocked')) {
            return;
        }

        $this->safely(fn () => $this->notifier->send(
            "IP {$rule->ip} blocked",
            $rule->reason ?? 'Blocked automatically.',
            [
                'IP' => $rule->ip,
                'Until' => $rule->expires_at?->toDayDateTimeString() ?? 'permanent',
                'Strike' => (string) $rule->strikes,
            ],
            'blocked|'.$rule->ip,
        ));
    }

    public function handleAttack(AttackDetected $event): void
    {
        $violation = $event->violation;

        if (! $event->blocked || in_array($violation->type, self::QUIET_TYPES, true) || ! $this->settings->enabled('notifications.on_attack')) {
            return;
        }

        $request = $event->request;

        $this->safely(fn () => $this->notifier->send(
            Labels::type($violation->type).' attempt blocked',
            $violation->description,
            [
                'IP' => (string) $request->ip(),
                'Request' => $request->method().' '.$request->fullUrl(),
                'Field' => $violation->field,
                'Payload' => $violation->payload !== null ? mb_strimwidth($violation->payload, 0, 300, '…') : null,
            ],
            'attack|'.$violation->type.'|'.$request->ip(),
        ));
    }

    protected function safely(callable $callback): void
    {
        try {
            $callback();
        } catch (Throwable $e) {
            // A broken mail server or webhook must never break the request.
            report($e);
        }
    }
}
