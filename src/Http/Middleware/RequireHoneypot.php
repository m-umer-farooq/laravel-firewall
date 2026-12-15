<?php

namespace Shieldwall\Firewall\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Shieldwall\Firewall\Firewall;
use Shieldwall\Firewall\Guards\HoneypotGuard;
use Symfony\Component\HttpFoundation\Response;

/**
 * Route middleware "firewall.honeypot": the form must include the
 * @firewallHoneypot fields, so bots that strip unknown fields are caught too.
 */
class RequireHoneypot
{
    public function __construct(protected Firewall $firewall) {}

    public function handle(Request $request, Closure $next): Response
    {
        $settings = $this->firewall->settings();

        if ($request->isMethodSafe() || ! $settings->enabled('enabled') || $this->firewall->isWhitelisted((string) $request->ip())) {
            return $next($request);
        }

        if ($violation = HoneypotGuard::checkForm($request, $settings, true)) {
            if ($response = $this->firewall->handleViolation($request, $violation)) {
                return $response;
            }
        }

        return $next($request);
    }
}
