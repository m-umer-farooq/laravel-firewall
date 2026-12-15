<?php

namespace Shieldwall\Firewall\Support;

final class Violation
{
    public function __construct(
        public readonly string $type,
        public readonly string $description,
        public readonly ?string $field = null,
        public readonly ?string $payload = null,
        public readonly ?int $status = null,
        public readonly bool $countsTowardAutoBlock = true,
        public readonly bool $shouldLog = true,
        public readonly array $headers = [],
        // Ban the IP right away instead of counting toward auto-block
        // (honeypot traps: no legitimate visitor ever hits them).
        public readonly bool $instantBan = false,
    ) {}

    public function with(array $changes): self
    {
        return new self(...array_merge(get_object_vars($this), $changes));
    }
}
