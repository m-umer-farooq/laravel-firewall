<?php

namespace Shieldwall\Firewall\Events;

use Illuminate\Http\Request;
use Shieldwall\Firewall\Support\Violation;

class AttackDetected
{
    public function __construct(
        public readonly Request $request,
        public readonly Violation $violation,
        public readonly bool $blocked,
    ) {}
}
