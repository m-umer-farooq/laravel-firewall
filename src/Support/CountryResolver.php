<?php

namespace Shieldwall\Firewall\Support;

use Illuminate\Http\Request;
use Throwable;

/**
 * Works out a visitor's country: first from a CDN header (Cloudflare's
 * CF-IPCountry by default), then from a local MaxMind GeoLite2 database
 * if one is configured. Bind your own subclass to use another source.
 */
class CountryResolver
{
    /** @var object|false|null */
    protected static mixed $reader = null;

    public function resolve(Request $request, Settings $settings): ?string
    {
        if ($request->attributes->has('firewall.country')) {
            return $request->attributes->get('firewall.country');
        }

        $country = $this->fromHeader($request, $settings) ?? $this->fromDatabase((string) $request->ip());

        $request->attributes->set('firewall.country', $country);

        return $country;
    }

    public function fromHeader(Request $request, Settings $settings): ?string
    {
        $header = (string) $settings->get('guards.country.header', 'CF-IPCountry');

        return $header === '' ? null : static::normalize((string) $request->header($header));
    }

    public function fromDatabase(string $ip): ?string
    {
        $reader = $this->reader();

        if (! $reader || $ip === '') {
            return null;
        }

        try {
            return static::normalize((string) $reader->country($ip)->country->isoCode);
        } catch (Throwable) {
            return null; // private / unknown address
        }
    }

    protected function reader(): mixed
    {
        if (static::$reader !== null) {
            return static::$reader;
        }

        $path = (string) config('firewall.guards.country.maxmind_database');

        if ($path === '' || ! is_file($path) || ! class_exists(\GeoIp2\Database\Reader::class)) {
            return static::$reader = false;
        }

        try {
            return static::$reader = new \GeoIp2\Database\Reader($path);
        } catch (Throwable) {
            return static::$reader = false;
        }
    }

    public static function normalize(string $value): ?string
    {
        $value = strtoupper(trim($value));

        // XX = unknown; T1 (Tor) is kept so it can be blocked explicitly.
        return preg_match('/^[A-Z][A-Z0-9]$/', $value) && $value !== 'XX' ? $value : null;
    }

    public static function flush(): void
    {
        static::$reader = null;
    }
}
