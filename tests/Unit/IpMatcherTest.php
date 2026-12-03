<?php

namespace Shieldwall\Firewall\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Shieldwall\Firewall\Support\IpMatcher;

class IpMatcherTest extends TestCase
{
    public static function matchCases(): array
    {
        return [
            'exact v4' => ['203.0.113.7', '203.0.113.7', true],
            'different v4' => ['203.0.113.8', '203.0.113.7', false],
            'cidr v4 inside' => ['10.20.30.40', '10.0.0.0/8', true],
            'cidr v4 outside' => ['11.0.0.1', '10.0.0.0/8', false],
            'cidr /32' => ['192.0.2.1', '192.0.2.1/32', true],
            'wildcard v4' => ['192.168.1.55', '192.168.1.*', true],
            'wildcard v4 miss' => ['192.168.2.55', '192.168.1.*', false],
            'wildcard two octets' => ['172.16.9.9', '172.16.*.*', true],
            'exact v6 normalised' => ['2001:db8::1', '2001:0db8:0000:0000:0000:0000:0000:0001', true],
            'cidr v6' => ['2001:db8:abcd::1', '2001:db8::/32', true],
            'cidr v6 miss' => ['2001:db9::1', '2001:db8::/32', false],
            'v4 against v6 range' => ['10.0.0.1', '2001:db8::/32', false],
            'empty rule' => ['10.0.0.1', '', false],
        ];
    }

    #[DataProvider('matchCases')]
    public function test_matching(string $ip, string $rule, bool $expected): void
    {
        $this->assertSame($expected, IpMatcher::matches($ip, $rule));
    }

    public function test_rule_validation(): void
    {
        foreach (['1.2.3.4', '10.0.0.0/8', '192.168.1.*', '2001:db8::/32', '::1', '2001:db8:*'] as $valid) {
            $this->assertTrue(IpMatcher::isValidRule($valid), $valid);
        }

        foreach (['', 'abc', '1.2.3', '10.0.0.0/33', '1.2.3.4/x', '2001:db8::/129', '999.1.1.1', 'a.b.c.*'] as $invalid) {
            $this->assertFalse(IpMatcher::isValidRule($invalid), $invalid);
        }
    }
}
