<?php

namespace Shieldwall\Firewall\Tests;

use Illuminate\Auth\GenericUser;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Gate;
use Orchestra\Testbench\TestCase as Orchestra;
use Shieldwall\Firewall\Firewall;
use Shieldwall\Firewall\FirewallServiceProvider;

abstract class TestCase extends Orchestra
{
    use RefreshDatabase;

    protected function getPackageProviders($app): array
    {
        return [FirewallServiceProvider::class];
    }

    protected function getPackageAliases($app): array
    {
        return ['Firewall' => \Shieldwall\Firewall\Facades\Firewall::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('app.key', 'base64:'.base64_encode(str_repeat('a', 32)));
        $app['config']->set('database.default', 'testing');
        $app['config']->set('cache.default', 'array');
        $app['config']->set('firewall.middleware.global', true);
    }

    protected function defineRoutes($router): void
    {
        $router->middleware('web')->group(function ($router) {
            $router->get('/', fn () => 'home');
            $router->any('/test', fn () => 'ok');
            $router->get('/webhooks/stripe', fn () => 'hook');
            $router->post('/expired-form', fn () => abort(419));
            $router->get('/login', fn () => 'login');
            $router->post('/login', fn () => 'login');
            $router->middleware('firewall.admin')->get('/admin-area', fn () => 'admin');
        });

        $router->middleware('api')->prefix('api')->group(function ($router) {
            $router->post('/items', fn () => ['ok' => true]);
        });
    }

    protected function tearDown(): void
    {
        Firewall::flushExtensions();

        parent::tearDown();
    }

    protected function fromIp(string $ip): static
    {
        return $this->withServerVariables(['REMOTE_ADDR' => $ip]);
    }

    protected function actingAsAdmin(): static
    {
        Gate::define('viewFirewall', fn ($user = null) => $user !== null);

        return $this->actingAs(new GenericUser(['id' => 1, 'name' => 'Admin']));
    }
}
