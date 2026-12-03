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
    ) {}
}
