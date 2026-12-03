<?php

namespace Shieldwall\Firewall\Facades;

use Illuminate\Support\Facades\Facade;

/**
 * @method static \Shieldwall\Firewall\Models\FirewallIp block(string $ip, ?string $reason = null, ?int $minutes = null, string $source = 'manual')
 * @method static bool unblock(string $ip)
 * @method static \Shieldwall\Firewall\Models\FirewallIp whitelist(string $ip, ?string $reason = null, ?int $minutes = null)
 * @method static bool isBlocked(string $ip)
 * @method static bool isWhitelisted(string $ip)
 * @method static \Symfony\Component\HttpFoundation\Response|null inspect(\Illuminate\Http\Request $request)
 * @method static \Shieldwall\Firewall\Support\Settings settings()
 * @method static \Shieldwall\Firewall\Support\IpRules ips()
 * @method static void extend(string|\Shieldwall\Firewall\Guards\Guard $guard)
 *
 * @see \Shieldwall\Firewall\Firewall
 */
class Firewall extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return \Shieldwall\Firewall\Firewall::class;
    }
}
