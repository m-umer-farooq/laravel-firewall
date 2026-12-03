<?php

namespace Shieldwall\Firewall\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Shieldwall\Firewall\Support\AdminAccess;
use Symfony\Component\HttpFoundation\Response;

class Authorize
{
    public function __construct(protected AdminAccess $access) {}

    public function handle(Request $request, Closure $next): Response
    {
        abort_unless($this->access->allows($request->ip()), 404);

        abort_unless(Gate::forUser($request->user())->allows('viewFirewall'), 403);

        return $next($request);
    }
}
