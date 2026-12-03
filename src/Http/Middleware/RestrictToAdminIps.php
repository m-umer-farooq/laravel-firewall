<?php

namespace Shieldwall\Firewall\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Shieldwall\Firewall\Support\AdminAccess;
use Symfony\Component\HttpFoundation\Response;

/**
 * Only lets allowlisted admin IPs through. Apply it to your own admin area:
 * Route::middleware(['auth', 'firewall.admin'])->prefix('admin')->group(...)
 */
class RestrictToAdminIps
{
    public function __construct(protected AdminAccess $access) {}

    public function handle(Request $request, Closure $next): Response
    {
        // 404 rather than 403, so the admin area's existence isn't revealed.
        abort_unless($this->access->allows($request->ip()), 404);

        return $next($request);
    }
}
