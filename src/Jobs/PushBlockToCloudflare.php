<?php

namespace Shieldwall\Firewall\Jobs;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Shieldwall\Firewall\Support\Cloudflare;

class PushBlockToCloudflare implements ShouldQueue
{
    use Dispatchable, InteractsWithQueue, Queueable;

    public int $tries = 3;

    public function __construct(
        public string $ip,
        public ?string $reason = null,
    ) {}

    public function handle(Cloudflare $cloudflare): void
    {
        $cloudflare->push($this->ip, $this->reason);
    }
}
