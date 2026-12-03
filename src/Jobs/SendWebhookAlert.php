<?php

namespace Shieldwall\Firewall\Jobs;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Support\Facades\Http;

/**
 * Posts an alert to a webhook. The payload has both "text" (Slack, Google
 * Chat, Mattermost) and "content" (Discord) keys, plus structured fields.
 */
class SendWebhookAlert implements ShouldQueue
{
    use Dispatchable, InteractsWithQueue, Queueable;

    public int $tries = 3;

    public function __construct(
        public string $url,
        public array $payload,
    ) {}

    public function handle(): void
    {
        Http::timeout(5)->acceptJson()->post($this->url, $this->payload)->throw();
    }
}
