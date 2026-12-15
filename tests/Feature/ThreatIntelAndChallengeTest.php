<?php

namespace Shieldwall\Firewall\Tests\Feature;

use Illuminate\Support\Facades\Http;
use Shieldwall\Firewall\Models\FirewallIp;
use Shieldwall\Firewall\Models\FirewallLog;
use Shieldwall\Firewall\Support\Challenge;
use Shieldwall\Firewall\Support\Settings;
use Shieldwall\Firewall\Support\ThreatFeeds;
use Shieldwall\Firewall\Tests\TestCase;

class ThreatIntelAndChallengeTest extends TestCase
{
    protected bool $feedsDown = false;

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('firewall.guards.threat_intel.feeds', [
            'tor' => ['url' => 'https://feeds.test/tor'],
            'drop' => ['url' => 'https://feeds.test/drop.json'],
            'custom' => ['url' => 'https://feeds.test/custom.txt'],
            'off' => ['enabled' => false, 'url' => 'https://feeds.test/off'],
        ]);
    }

    protected function setUp(): void
    {
        parent::setUp();

        ThreatFeeds::flushMemo();

        $this->feedsDown = false;

        $responses = [
            'feeds.test/tor' => fn () => Http::response("198.51.100.10\n198.51.100.11\n"),
            'feeds.test/drop.json' => fn () => Http::response(
                '{"cidr":"203.0.113.0/24","sblid":"SBL1","rir":"arin"}'."\n"
                .'{"cidr":"2001:db8::/32","sblid":"SBL2","rir":"ripencc"}'."\n"
                .'{"type":"metadata","timestamp":1700000000,"size":2}'
            ),
            'feeds.test/custom.txt' => fn () => Http::response("# comment\n; another\n192.0.2.0/25 ; SBL3\n10.9.9.9 some note\nnot-an-ip\n"),
        ];

        Http::fake(function ($request) use ($responses) {
            if ($this->feedsDown) {
                return Http::response('down', 503);
            }

            foreach ($responses as $url => $response) {
                if (str_contains($request->url(), $url)) {
                    return $response();
                }
            }

            return Http::response('', 404);
        });
    }

    protected function syncAndEnable(): void
    {
        $this->artisan('firewall:sync-feeds')->assertSuccessful();

        app(Settings::class)->save(['guards.threat_intel.enabled' => true]);
        app()->forgetScopedInstances();
    }

    /* ---------------- Threat feeds ---------------- */

    public function test_feeds_are_parsed_and_compiled(): void
    {
        $feeds = app(ThreatFeeds::class);
        $result = $feeds->sync();

        $this->assertSame(['tor' => 2, 'drop' => 2, 'custom' => 2], $result);
        $this->assertSame('tor', $feeds->lookup('198.51.100.11'));
        $this->assertSame('drop', $feeds->lookup('203.0.113.200'));
        $this->assertSame('drop', $feeds->lookup('2001:db8::1'));
        $this->assertSame('custom', $feeds->lookup('192.0.2.127'));
        $this->assertNull($feeds->lookup('192.0.2.128'));
        $this->assertSame('custom', $feeds->lookup('10.9.9.9'));
        $this->assertNull($feeds->lookup('8.8.8.8'));
        $this->assertNull($feeds->lookup('2001:db9::1'));

        Http::assertNotSent(fn ($request) => str_contains($request->url(), 'feeds.test/off'));
    }

    public function test_failed_download_keeps_previous_copy(): void
    {
        $feeds = app(ThreatFeeds::class);
        $feeds->sync();

        $this->feedsDown = true;
        $result = $feeds->sync('tor');

        $this->assertSame('HTTP 503', $result['tor']);
        $this->assertSame('tor', $feeds->lookup('198.51.100.10'));
        $this->assertSame('HTTP 503', $feeds->status()['tor']['error']);
        $this->assertSame(2, $feeds->status()['tor']['count']);
    }

    public function test_listed_ips_are_blocked_without_auto_ban(): void
    {
        $this->syncAndEnable();

        for ($i = 0; $i < 6; $i++) {
            $this->fromIp('198.51.100.10')->get('/test')->assertForbidden();
        }

        $this->assertSame(0, FirewallIp::count(), 'Feed hits must not escalate to bans');
        $this->assertSame('threat_intel', FirewallLog::first()->type);
        $this->fromIp('8.8.8.8')->get('/test')->assertOk();
    }

    public function test_guard_is_off_by_default(): void
    {
        app(ThreatFeeds::class)->sync();

        $this->fromIp('198.51.100.10')->get('/test')->assertOk();
    }

    public function test_feeds_can_be_ignored(): void
    {
        $this->syncAndEnable();
        app(Settings::class)->save(['guards.threat_intel.ignore_feeds' => ['tor']]);
        app()->forgetScopedInstances();

        $this->fromIp('198.51.100.10')->get('/test')->assertOk();
        $this->fromIp('203.0.113.5')->get('/test')->assertForbidden();
    }

    /* ---------------- Browser challenge ---------------- */

    protected function enableChallenge(array $extra = []): void
    {
        $this->syncAndEnable();
        app(Settings::class)->save(['challenge.enabled' => true, 'challenge.difficulty' => 8] + $extra);
        app()->forgetScopedInstances();
    }

    protected function solve(array $challenge): int
    {
        for ($counter = 0; ; $counter++) {
            if (Challenge::leadingZeroBits(hash('sha256', $challenge['nonce'].$counter, true)) >= $challenge['difficulty']) {
                return $counter;
            }
        }
    }

    protected function challengeFromPage(string $html): array
    {
        preg_match_all('/name="(\w+)" value="([^"]*)"/', $html, $m);

        return array_map('html_entity_decode', array_combine($m[1], $m[2]));
    }

    public function test_listed_ip_gets_challenge_page_instead_of_block(): void
    {
        $this->enableChallenge();

        $response = $this->fromIp('198.51.100.10')->get('/test?page=2');
        $response->assertForbidden()->assertSee('Checking your browser')->assertHeader('Cache-Control', 'no-store, private');

        $this->assertStringContainsString('(challenged)', FirewallLog::sole()->description);
        $this->assertFalse((bool) FirewallLog::sole()->blocked);
    }

    public function test_solving_the_challenge_grants_clearance(): void
    {
        $this->enableChallenge();

        $fields = $this->challengeFromPage($this->fromIp('198.51.100.10')->get('/test?page=2')->getContent());
        $fields['counter'] = (string) $this->solve($fields);

        $response = $this->fromIp('198.51.100.10')->post('/_firewall/challenge', $fields);
        $response->assertRedirect('/test?page=2');

        $cookie = collect($response->headers->getCookies())->firstWhere(fn ($c) => $c->getName() === 'firewall_clearance');
        $this->assertNotNull($cookie);
        $this->assertTrue($cookie->isHttpOnly());

        app()->forgetScopedInstances();
        $this->withUnencryptedCookie('firewall_clearance', $cookie->getValue())
            ->fromIp('198.51.100.10')->get('/test')->assertOk();

        // Bound to the IP: useless when copied to another listed IP.
        app()->forgetScopedInstances();
        $this->withUnencryptedCookie('firewall_clearance', $cookie->getValue())
            ->fromIp('198.51.100.11')->get('/test')->assertForbidden();
    }

    public function test_clearance_works_from_raw_cookie_header(): void
    {
        $this->enableChallenge();

        $fields = $this->challengeFromPage($this->fromIp('198.51.100.10')->get('/test')->getContent());
        $fields['counter'] = (string) $this->solve($fields);
        $cookie = collect($this->fromIp('198.51.100.10')->post('/_firewall/challenge', $fields)->headers->getCookies())->first();

        app()->forgetScopedInstances();
        $this->withHeader('Cookie', 'other=1; firewall_clearance='.$cookie->getValue())
            ->fromIp('198.51.100.10')->get('/test')->assertOk();
    }

    public function test_wrong_or_replayed_solutions_are_rejected(): void
    {
        $this->enableChallenge();

        $fields = $this->challengeFromPage($this->fromIp('198.51.100.10')->get('/test')->getContent());
        $solution = $this->solve($fields);

        // Wrong counter (almost certainly not a solution with 8 bits... pick one that isn't).
        $wrong = $solution + 1;
        while (Challenge::leadingZeroBits(hash('sha256', $fields['nonce'].$wrong, true)) >= 8) {
            $wrong++;
        }
        $this->fromIp('198.51.100.10')->post('/_firewall/challenge', ['counter' => (string) $wrong] + $fields)->assertForbidden();

        // Tampered difficulty.
        $this->fromIp('198.51.100.10')->post('/_firewall/challenge', ['counter' => (string) $solution, 'difficulty' => 1] + $fields)->assertForbidden();

        // First use works, replay fails.
        $this->fromIp('198.51.100.10')->post('/_firewall/challenge', ['counter' => (string) $solution] + $fields)->assertRedirect();
        $this->fromIp('198.51.100.10')->post('/_firewall/challenge', ['counter' => (string) $solution] + $fields)->assertForbidden();

        $this->assertSame(3, FirewallLog::where('type', 'challenge')->count());
    }

    public function test_redirect_is_kept_on_this_site(): void
    {
        $this->assertSame('/', Challenge::safeRedirect('https://evil.example/'));
        $this->assertSame('/', Challenge::safeRedirect('//evil.example/'));
        $this->assertSame('/', Challenge::safeRedirect('/\\evil.example'));
        $this->assertSame('/account?x=1', Challenge::safeRedirect('/account?x=1'));
    }

    public function test_api_requests_are_blocked_not_challenged(): void
    {
        $this->enableChallenge();

        $this->fromIp('198.51.100.10')->getJson('/test')->assertForbidden()->assertJson(['message' => true]);
        $this->fromIp('198.51.100.10')->post('/test')->assertForbidden()->assertDontSee('Checking your browser');
    }

    public function test_under_attack_mode_challenges_everyone(): void
    {
        $this->enableChallenge(['challenge.under_attack' => true]);

        $this->fromIp('8.8.8.8')->get('/test')->assertForbidden()->assertSee('Checking your browser');
        $this->fromIp('8.8.8.8')->getJson('/test')->assertOk();
        $this->assertSame(0, FirewallLog::count(), 'Under attack mode does not log every visitor');
    }

    public function test_leading_zero_bits(): void
    {
        $this->assertSame(8, Challenge::leadingZeroBits("\x00\xff"));
        $this->assertSame(12, Challenge::leadingZeroBits("\x00\x0f"));
        $this->assertSame(0, Challenge::leadingZeroBits("\x80"));
        $this->assertSame(7, Challenge::leadingZeroBits("\x01"));
    }
}
