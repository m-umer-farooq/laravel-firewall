<?php

namespace Shieldwall\Firewall\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Shieldwall\Firewall\Firewall;
use Symfony\Component\HttpFoundation\Response;

class FirewallMiddleware
{
    public function __construct(protected Firewall $firewall) {}

    public function handle(Request $request, Closure $next): Response
    {
        // Run once per request even if registered globally and in a group.
        if ($request->attributes->get('firewall.inspected')) {
            return $next($request);
        }

        $request->attributes->set('firewall.inspected', true);

        if ($blocked = $this->firewall->inspect($request)) {
            return $blocked;
        }

        $response = $next($request);

        $this->firewall->inspectResponse($request, $response);

        return $response;
    }
}
