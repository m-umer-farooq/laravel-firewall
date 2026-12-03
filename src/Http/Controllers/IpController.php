<?php

namespace Shieldwall\Firewall\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\View\View;
use Shieldwall\Firewall\Firewall;
use Shieldwall\Firewall\Models\FirewallIp;
use Shieldwall\Firewall\Support\IpMatcher;

class IpController extends Controller
{
    public function index(Request $request): View
    {
        $type = $request->query('type') === FirewallIp::WHITELIST ? FirewallIp::WHITELIST : FirewallIp::BLACKLIST;
        $search = trim((string) $request->query('q', ''));

        $rules = FirewallIp::query()
            ->where('type', $type)
            ->when($search !== '', fn ($q) => $q->where(fn ($q) => $q
                ->where('ip', 'like', "%{$search}%")
                ->orWhere('reason', 'like', "%{$search}%")))
            ->latest('id')
            ->paginate(25)
            ->withQueryString();

        return view('firewall::ips', [
            'type' => $type,
            'search' => $search,
            'rules' => $rules,
            'counts' => [
                FirewallIp::BLACKLIST => FirewallIp::query()->blacklist()->active()->count(),
                FirewallIp::WHITELIST => FirewallIp::query()->whitelist()->active()->count(),
            ],
            'static' => (array) config('firewall.'.$type, []),
            'currentIp' => $request->ip(),
        ]);
    }

    public function store(Request $request, Firewall $firewall): RedirectResponse
    {
        $data = $request->validate([
            'ip' => ['required', 'string', 'max:64', function ($attribute, $value, $fail) {
                if (! IpMatcher::isValidRule($value)) {
                    $fail('Enter a valid IP address, CIDR range (10.0.0.0/8) or wildcard (192.168.1.*).');
                }
            }],
            'type' => ['required', 'in:whitelist,blacklist'],
            'reason' => ['nullable', 'string', 'max:255'],
            'minutes' => ['nullable', 'integer', 'min:1', 'max:5256000'],
        ]);

        $ip = trim($data['ip']);
        $minutes = isset($data['minutes']) ? (int) $data['minutes'] : null;

        if ($data['type'] === FirewallIp::BLACKLIST) {
            if (IpMatcher::matches((string) $request->ip(), $ip)) {
                return back()->withInput()->withErrors([
                    'ip' => 'This rule matches your own IP address ('.$request->ip().') and would lock you out.',
                ]);
            }

            $firewall->block($ip, $data['reason'] ?? null, $minutes);
        } else {
            $firewall->whitelist($ip, $data['reason'] ?? null, $minutes);
        }

        return redirect()
            ->route('firewall.ips.index', ['type' => $data['type']])
            ->with('firewall.status', "{$ip} added to the {$data['type']}.");
    }

    public function destroy(int $id, Firewall $firewall): RedirectResponse
    {
        $rule = FirewallIp::query()->findOrFail($id);
        $rule->delete();
        $firewall->ips()->flush();

        return back()->with('firewall.status', "{$rule->ip} removed from the {$rule->type}.");
    }
}
