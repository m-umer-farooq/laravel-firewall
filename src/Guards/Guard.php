<?php

namespace Shieldwall\Firewall\Guards;

use Illuminate\Http\Request;
use Shieldwall\Firewall\Support\Settings;
use Shieldwall\Firewall\Support\Violation;

interface Guard
{
    /**
     * Short identifier. Used as the settings key (guards.{key}.enabled)
     * and as the log "type".
     */
    public function key(): string;

    /**
     * Human readable name for the dashboard.
     */
    public function label(): string;

    public function check(Request $request, Settings $settings): ?Violation;
}
