<?php

namespace Shieldwall\Firewall\Listeners;

use Shieldwall\Firewall\Events\IpBlocked;
use Shieldwall\Firewall\Jobs\PushBlockToCloudflare;
use Shieldwall\Firewall\Support\Cloudflare;
use Throwable;

/**
 * Pushes each new block to Cloudflare right away (queued when a queue
 * worker runs). Unblocks and expiries are handled by firewall:cloudflare-sync.
 */
class SyncBlockToCloudflare
{
    public function __construct(protected Cloudflare $cloudflare) {}

    public function handle(IpBlocked $event): void
    {
        if (! config('firewall.cloudflare.sync_on_block', true) || ! $this->cloudflare->configured()) {
            return;
        }

        try {
            PushBlockToCloudflare::dispatch($event->rule->ip, $event->rule->reason);
        } catch (Throwable $e) {
            report($e);
        }
    }
}
