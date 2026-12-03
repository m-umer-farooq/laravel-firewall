<?php

namespace Shieldwall\Firewall\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Shieldwall\Firewall\FirewallServiceProvider;

class ConfigMergeTest extends TestCase
{
    public function test_old_published_config_still_gets_new_nested_defaults(): void
    {
        $defaults = ['guards' => ['sqli' => ['enabled' => true], 'csrf' => ['enabled' => true, 'except' => ['api/*']]], 'admin' => ['allowed_ips' => []]];
        $published = ['guards' => ['sqli' => ['enabled' => false]]];

        $merged = FirewallServiceProvider::mergeConfig($defaults, $published);

        $this->assertFalse($merged['guards']['sqli']['enabled'], 'App value wins');
        $this->assertTrue($merged['guards']['csrf']['enabled'], 'New nested default added');
        $this->assertSame(['allowed_ips' => []], $merged['admin']);
    }

    public function test_lists_are_replaced_not_merged(): void
    {
        $merged = FirewallServiceProvider::mergeConfig(
            ['patterns' => ['sqlmap', 'nikto', 'nmap']],
            ['patterns' => ['custom']],
        );

        $this->assertSame(['custom'], $merged['patterns']);
    }
}
