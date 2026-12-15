<?php

namespace Shieldwall\Firewall;

use Illuminate\Auth\Events\Failed;
use Shieldwall\Firewall\Events\AttackDetected;
use Shieldwall\Firewall\Events\IpBlocked;
use Shieldwall\Firewall\Http\Middleware\RestrictToAdminIps;
use Shieldwall\Firewall\Listeners\SendSecurityNotification;
use Shieldwall\Firewall\Support\AdminAccess;
use Shieldwall\Firewall\Support\CountryResolver;
use Shieldwall\Firewall\Support\Notifier;
use Illuminate\Contracts\Http\Kernel as HttpKernel;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;
use Shieldwall\Firewall\Http\Middleware\Authorize;
use Shieldwall\Firewall\Http\Middleware\FirewallMiddleware;
use Shieldwall\Firewall\Listeners\RecordFailedLogin;
use Shieldwall\Firewall\Support\IpRules;
use Shieldwall\Firewall\Support\Settings;

class FirewallServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        // Deep merge (Laravel's mergeConfigFrom is shallow), so options added in
        // a package update still get defaults when the app published an older
        // config/firewall.php.
        if (! ($this->app instanceof \Illuminate\Foundation\Application && $this->app->configurationIsCached())) {
            $config = $this->app->make('config');
            $config->set('firewall', static::mergeConfig(
                require __DIR__.'/../config/firewall.php',
                (array) $config->get('firewall', []),
            ));
        }

        // Scoped: resolved once per request (safe under Octane).
        $this->app->scoped(Settings::class);
        $this->app->scoped(IpRules::class);
        $this->app->scoped(Firewall::class);
        $this->app->scoped(AdminAccess::class);
        $this->app->scoped(Notifier::class);
        $this->app->singleton(CountryResolver::class);
        $this->app->scoped(Support\Challenge::class);
        $this->app->scoped(Support\SecurityHeaders::class);
        $this->app->scoped(Support\AccountLockout::class);
        $this->app->singleton(Support\ThreatFeeds::class);
        $this->app->singleton(Support\Cloudflare::class);
    }

    public function boot(): void
    {
        $this->loadViewsFrom(__DIR__.'/../resources/views', 'firewall');

        if (config('firewall.database.load_migrations', true)) {
            $this->loadMigrationsFrom(__DIR__.'/../database/migrations');
        }

        $this->registerPublishing();
        $this->registerCommands();
        $this->registerMiddleware();
        $this->registerRoutes();
        $this->registerGate();
        $this->registerBladeDirectives();

        Event::listen(Failed::class, RecordFailedLogin::class);
        Event::listen(\Illuminate\Auth\Events\Login::class, Listeners\ClearAccountFailures::class);
        Event::listen(IpBlocked::class, Listeners\SyncBlockToCloudflare::class);
        Event::listen(IpBlocked::class, [SendSecurityNotification::class, 'handleIpBlocked']);
        Event::listen(AttackDetected::class, [SendSecurityNotification::class, 'handleAttack']);
    }

    /**
     * Recursive merge where the app's values win. Associative arrays are
     * merged key by key; lists (patterns, IPs) are replaced as a whole.
     */
    public static function mergeConfig(array $defaults, array $app): array
    {
        foreach ($app as $key => $value) {
            $default = $defaults[$key] ?? null;

            $defaults[$key] = is_array($value) && is_array($default) && ! array_is_list($value) && ! array_is_list($default)
                ? static::mergeConfig($default, $value)
                : $value;
        }

        return $defaults;
    }

    protected function registerPublishing(): void
    {
        if (! $this->app->runningInConsole()) {
            return;
        }

        $this->publishes([
            __DIR__.'/../config/firewall.php' => config_path('firewall.php'),
        ], 'firewall-config');

        $this->publishes([
            __DIR__.'/../resources/views' => resource_path('views/vendor/firewall'),
        ], 'firewall-views');

        // publishesMigrations() (Laravel 11+) re-timestamps files on publish.
        $method = method_exists($this, 'publishesMigrations') ? 'publishesMigrations' : 'publishes';
        $this->{$method}([
            __DIR__.'/../database/migrations' => database_path('migrations'),
        ], 'firewall-migrations');
    }

    protected function registerCommands(): void
    {
        if (! $this->app->runningInConsole()) {
            return;
        }

        $this->commands([
            Console\InstallCommand::class,
            Console\BlockCommand::class,
            Console\UnblockCommand::class,
            Console\WhitelistCommand::class,
            Console\StatusCommand::class,
            Console\PruneCommand::class,
            Console\ResetSettingsCommand::class,
            Console\SyncFeedsCommand::class,
            Console\CloudflareSyncCommand::class,
            Console\UnlockAccountCommand::class,
            Console\ExportCommand::class,
            Console\ImportCommand::class,
        ]);
    }

    protected function registerMiddleware(): void
    {
        /** @var Router $router */
        $router = $this->app->make('router');

        $router->aliasMiddleware('firewall', FirewallMiddleware::class);
        $router->aliasMiddleware('firewall.admin', RestrictToAdminIps::class);
        $router->aliasMiddleware('firewall.honeypot', Http\Middleware\RequireHoneypot::class);

        $kernel = $this->app->make(HttpKernel::class);

        if (config('firewall.middleware.global', false)) {
            $kernel->pushMiddleware(FirewallMiddleware::class);

            return;
        }

        foreach ((array) config('firewall.middleware.groups', []) as $group) {
            // Go through the kernel: it re-syncs its groups onto the router,
            // which would otherwise wipe anything pushed to the router directly.
            if (method_exists($kernel, 'appendMiddlewareToGroup')) {
                $kernel->appendMiddlewareToGroup($group, FirewallMiddleware::class);
            } else {
                $router->pushMiddlewareToGroup($group, FirewallMiddleware::class);
            }
        }
    }

    protected function registerBladeDirectives(): void
    {
        $this->callAfterResolving('blade.compiler', function ($blade) {
            $blade->directive('firewallHoneypot', fn () => '<?php echo \\Shieldwall\\Firewall\\Support\\Honeypot::render(); ?>');
        });
    }

    protected function registerRoutes(): void
    {
        if ($this->app->routesAreCached()) {
            return;
        }

        // Package endpoints outside the dashboard: no session, no CSRF.
        Route::post(trim((string) config('firewall.challenge.path', '_firewall/challenge'), '/'), [Http\Controllers\ChallengeController::class, 'verify'])
            ->name('firewall.challenge.verify');

        if (config('firewall.metrics.enabled')) {
            Route::get(trim((string) config('firewall.metrics.path', 'firewall-metrics'), '/'), Http\Controllers\MetricsController::class)
                ->name('firewall.metrics');
        }

        if (! config('firewall.dashboard.enabled', true)) {
            return;
        }

        Route::group([
            'prefix' => trim((string) config('firewall.dashboard.path', 'firewall'), '/'),
            'domain' => config('firewall.dashboard.domain'),
            'middleware' => [...(array) config('firewall.dashboard.middleware', ['web', 'auth']), Authorize::class],
            'as' => 'firewall.',
        ], fn () => $this->loadRoutesFrom(__DIR__.'/../routes/web.php'));
    }

    /**
     * Default gate: dashboard only in the local environment. Override it by
     * defining "viewFirewall" in your own AuthServiceProvider/AppServiceProvider.
     */
    protected function registerGate(): void
    {
        $this->app->booted(function () {
            if (! Gate::has('viewFirewall')) {
                Gate::define('viewFirewall', fn ($user = null) => $this->app->environment('local'));
            }
        });
    }
}
