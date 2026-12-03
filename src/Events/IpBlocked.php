<?php

namespace Shieldwall\Firewall\Events;

use Shieldwall\Firewall\Models\FirewallIp;

class IpBlocked
{
    public function __construct(
        public readonly FirewallIp $rule,
    ) {}
}
