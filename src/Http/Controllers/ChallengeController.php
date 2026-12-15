<?php

namespace Shieldwall\Firewall\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Shieldwall\Firewall\Firewall;
use Shieldwall\Firewall\Support\Challenge;
use Shieldwall\Firewall\Support\Violation;
use Symfony\Component\HttpFoundation\Response;

class ChallengeController extends Controller
{
    public function verify(Request $request, Challenge $challenge, Firewall $firewall): Response
    {
        if (! $challenge->enabled()) {
            abort(404);
        }

        if ($error = $challenge->verify($request)) {
            // Forged or replayed solutions are an attack signal.
            $violation = new Violation('challenge', 'Failed browser challenge: '.$error, 'counter', (string) $request->input('counter'));
            $firewall->report($request, $violation, true);

            return $firewall->blockedResponse($request, $violation);
        }

        return redirect(Challenge::safeRedirect($request->input('redirect')))
            ->withCookie($challenge->clearanceCookie($request));
    }
}
