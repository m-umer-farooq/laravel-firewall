<?php

namespace Shieldwall\Firewall\Tests\Feature;

use Shieldwall\Firewall\Tests\TestCase;

/**
 * Registration through route middleware groups instead of globally.
 */
class GroupMiddlewareTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('firewall.middleware.global', false);
        $app['config']->set('firewall.middleware.groups', ['web']);
    }

    protected function defineRoutes($router): void
    {
        parent::defineRoutes($router);

        $router->get('/no-group', fn () => 'unprotected');
        $router->middleware('firewall')->get('/alias', fn () => 'alias');
    }

    public function test_group_routes_are_protected(): void
    {
        $this->get('/test?q='.urlencode('<script>x</script>'))->assertForbidden();
    }

    public function test_routes_outside_the_group_are_not(): void
    {
        $this->get('/no-group?q='.urlencode('<script>x</script>'))->assertOk();
    }

    public function test_alias_can_be_applied_per_route(): void
    {
        $this->get('/alias?q='.urlencode('<script>x</script>'))->assertForbidden();
    }
}
