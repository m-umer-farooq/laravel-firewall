<?php

namespace Shieldwall\Firewall\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\View\View;
use Shieldwall\Firewall\Firewall;
use Shieldwall\Firewall\Models\FirewallIp;
use Shieldwall\Firewall\Support\IpMatcher;
use Shieldwall\Firewall\Support\RuleTransfer;
use Symfony\Component\HttpFoundation\Response;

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

    public function export(RuleTransfer $transfer): Response
    {
        return response()->json($transfer->export(), 200, [
            'Content-Disposition' => 'attachment; filename="firewall-rules-'.now()->format('Y-m-d').'.json"',
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    }

    public function import(Request $request, RuleTransfer $transfer, Firewall $firewall): RedirectResponse
    {
        $request->validate(['file' => ['required', 'file', 'max:5120']]);

        try {
            $data = json_decode((string) file_get_contents($request->file('file')->getRealPath()), true, 512, JSON_THROW_ON_ERROR);
            $result = $transfer->import((array) $data);
        } catch (\JsonException|\InvalidArgumentException $e) {
            return back()->with('firewall.error', 'Import failed: '.$e->getMessage());
        }

        // Never let an import lock the current admin out.
        if ($firewall->isBlocked((string) $request->ip())) {
            $firewall->whitelist((string) $request->ip(), 'Kept access after an import');
        }

        $message = "Imported {$result['ips']} IP rules and {$result['settings']} settings.";

        if ($result['invalid'] !== []) {
            $message .= ' Skipped invalid entries: '.implode(', ', array_slice($result['invalid'], 0, 10)).'.';
        }

        return back()->with('firewall.status', $message);
    }
}
