<?php

namespace Shieldwall\Firewall\Guards;

use Illuminate\Http\Request;
use Shieldwall\Firewall\Support\CountryResolver;
use Shieldwall\Firewall\Support\Settings;
use Shieldwall\Firewall\Support\Violation;

class CountryGuard implements Guard
{
    public function __construct(protected CountryResolver $resolver) {}

    public function key(): string
    {
        return 'country';
    }

    public function label(): string
    {
        return 'Country blocking';
    }

    public static function country(Request $request, Settings $settings): ?string
    {
        return app(CountryResolver::class)->resolve($request, $settings);
    }

    public function check(Request $request, Settings $settings): ?Violation
    {
        $list = array_map('strtoupper', (array) $settings->get('guards.country.countries', []));

        if ($list === [] || ! $country = $this->resolver->resolve($request, $settings)) {
            return null;
        }

        $listed = in_array($country, $list, true);
        $blocked = $settings->get('guards.country.mode', 'deny') === 'allow' ? ! $listed : $listed;

        return $blocked ? new Violation('country', "Country {$country} is not allowed", 'country', $country) : null;
    }
}
