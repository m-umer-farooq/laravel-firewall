<?php

namespace Shieldwall\Firewall\Support;

use Symfony\Component\HttpFoundation\IpUtils;

final class IpMatcher
{
    /**
     * Does $ip match $rule? Rules may be an exact IP, a CIDR range
     * (v4 or v6) or a wildcard pattern such as 192.168.1.*.
     */
    public static function matches(string $ip, string $rule): bool
    {
        $rule = trim($rule);

        if ($rule === '' || $ip === '') {
            return false;
        }

        if (str_contains($rule, '*')) {
            $regex = '/^'.str_replace('\*', '[0-9a-fA-F]{0,4}', preg_quote($rule, '/')).'$/i';

            return (bool) preg_match($regex, $ip);
        }

        if (str_contains($rule, '/')) {
            return IpUtils::checkIp($ip, $rule);
        }

        $a = @inet_pton($ip);
        $b = @inet_pton($rule);

        return $a !== false && $b !== false ? $a === $b : strcasecmp($ip, $rule) === 0;
    }

    public static function matchesAny(string $ip, iterable $rules): bool
    {
        foreach ($rules as $rule) {
            if (self::matches($ip, (string) $rule)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Validate a rule entered by a user.
     */
    public static function isValidRule(string $rule): bool
    {
        $rule = trim($rule);

        if (filter_var($rule, FILTER_VALIDATE_IP)) {
            return true;
        }

        if (str_contains($rule, '/')) {
            [$address, $bits] = explode('/', $rule, 2);

            if (! ctype_digit($bits) || ! filter_var($address, FILTER_VALIDATE_IP)) {
                return false;
            }

            $max = filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ? 128 : 32;

            return (int) $bits >= 0 && (int) $bits <= $max;
        }

        if (str_contains($rule, '*')) {
            return (bool) preg_match('/^(\d{1,3}|\*)(\.(\d{1,3}|\*)){3}$/', $rule)
                || (bool) preg_match('/^[0-9a-fA-F:*]+$/', $rule) && str_contains($rule, ':');
        }

        return false;
    }
}
