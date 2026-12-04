<?php

namespace RiloArbabillah\LaravelCrowdSec;

use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Login;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\ServiceProvider;
use RiloArbabillah\LaravelCrowdSec\Console\Commands\CrowdSecCleanup;
use RiloArbabillah\LaravelCrowdSec\Console\Commands\CrowdSecStats;
use RiloArbabillah\LaravelCrowdSec\Console\Commands\CrowdSecWhitelist;
use RiloArbabillah\LaravelCrowdSec\Http\Middleware\CrowdSecProtection;
use RiloArbabillah\LaravelCrowdSec\Models\IpBehavior;
use RiloArbabillah\LaravelCrowdSec\Services\CrowdSecService;
use RiloArbabillah\LaravelCrowdSec\Services\SecurityEventContextService;

class CrowdSecServiceProvider extends ServiceProvider
{
    /**
     * Register services.
     */
    public function register(): void
    {
        // Fill in package defaults for top-level keys missing from the app's
        // config (unpublished, or published by an older version). Shallow:
        // a published `waf` or `behavior` array replaces the package one.
        $this->mergeConfigFrom(__DIR__.'/../config/crowdsec-scenarios.php', 'crowdsec-scenarios');

        // Register the main service
        $this->app->singleton('crowdsec', function ($app) {
            return new CrowdSecService($app->make(SecurityEventContextService::class));
        });

        // Register the facade
        $this->app->alias('crowdsec', CrowdSecService::class);

        // Register GeoIP service
        $this->app->singleton(\RiloArbabillah\LaravelCrowdSec\Services\GeoIpService::class);
    }

    /**
     * Bootstrap services.
     */
    public function boot(): void
    {
        // Load migrations
        $this->loadMigrationsFrom(__DIR__.'/Database/Migrations');

        // Publish config
        $this->publishes([
            __DIR__.'/../config/crowdsec-scenarios.php' => config_path('crowdsec-scenarios.php'),
        ], 'crowdsec-config');

        // Load API routes (if enabled)
        if (config('crowdsec-scenarios.api.enabled', false)) {
            $this->loadRoutesFrom(__DIR__.'/../routes/api.php');
        }

        // Load metrics route (if enabled)
        if (config('crowdsec-scenarios.metrics.enabled', false)) {
            $this->loadRoutesFrom(__DIR__.'/../routes/metrics.php');
        }

        // Load dashboard routes (if enabled)
        if (config('crowdsec-scenarios.dashboard.enabled', false)) {
            $this->loadRoutesFrom(__DIR__.'/../routes/web.php');
        }

        // Dashboard/API authorization. Deny by default outside `local`; the app
        // grants access by defining these gates (its providers boot after ours).
        foreach (['viewCrowdSec', 'manageCrowdSec'] as $ability) {
            if (! Gate::has($ability)) {
                Gate::define($ability, fn ($user) => $this->app->environment('local'));
            }
        }

        // Register views
        $this->loadViewsFrom(__DIR__.'/../resources/views', 'crowdsec');

        // Publish views
        $this->publishes([
            __DIR__.'/../resources/views' => resource_path('views/vendor/crowdsec'),
        ], 'crowdsec-views');

        // Register commands
        if ($this->app->runningInConsole()) {
            $this->commands([
                CrowdSecCleanup::class,
                CrowdSecStats::class,
                CrowdSecWhitelist::class,
                \RiloArbabillah\LaravelCrowdSec\Console\Commands\CrowdSecBlock::class,
                \RiloArbabillah\LaravelCrowdSec\Console\Commands\CrowdSecUnblock::class,
                \RiloArbabillah\LaravelCrowdSec\Console\Commands\CrowdSecExport::class,
                \RiloArbabillah\LaravelCrowdSec\Console\Commands\CrowdSecDoctor::class,
            ]);
        }

        // Register middleware
        $router = $this->app['router'];
        $router->aliasMiddleware('crowdsec', CrowdSecProtection::class);
        $router->aliasMiddleware('crowdsec.honeypot', \RiloArbabillah\LaravelCrowdSec\Http\Middleware\HoneypotTrap::class);
        $router->aliasMiddleware('crowdsec.rate', \RiloArbabillah\LaravelCrowdSec\Http\Middleware\CrowdSecRateLimit::class);

        // Reset the login window after a successful login. Unblocking and
        // threat-score resets are secure opt-ins for backward compatibility.
        // Login (not Authenticated) so this runs once per login, not on every
        // request that restores a session user.
        Event::listen(Login::class, function (Login $event) {
            $ip = request()->ip() ?? 'unknown';
            $service = app('crowdsec');

            if (config('crowdsec-scenarios.behavior.unblock_on_authentication', false)) {
                $service->unblockIp($ip);
            }

            $behavior = IpBehavior::where('ip', $ip)->first();
            if ($behavior) {
                $behavior->resetAuthenticationState(
                    (bool) config('crowdsec-scenarios.behavior.reset_threat_score_on_authentication', false),
                );
            }
        });

        // Count failed logins from any auth flow. Livewire/Filament logins never
        // hit a configured login route; path-matched routes are already counted
        // by the middleware. Runs inside the app's Auth::attempt(), so it fails
        // open like the middleware instead of breaking the login flow.
        Event::listen(Failed::class, function (Failed $event) {
            if (! config('crowdsec-scenarios.behavior.track_failed_auth_event', true)) {
                return;
            }

            $request = request();
            $ip = $request->ip() ?? 'unknown';

            try {
                $service = app('crowdsec');

                if (! $service->isEnabled() || $service->isLoginRequest($request) || $service->isWhitelisted($ip)) {
                    return;
                }

                $request->attributes->remove(CrowdSecService::FAILED_LOGIN_TRACKED_ATTRIBUTE);
                $service->trackLoginAttempt($ip, addThreatScore: false);
                $request->attributes->set(CrowdSecService::FAILED_LOGIN_TRACKED_ATTRIBUTE, $ip);

                if ($service->exceedsLoginThreshold($ip)) {
                    $service->blockIp($ip, 'Too many login attempts', 15, 'login_threshold');
                }
            } catch (\Throwable $e) {
                Log::error('CrowdSec: Failed to track failed login — login flow continues (fail-open)', [
                    'error' => $e->getMessage(),
                    'error_class' => $e::class,
                    'ip' => $ip,
                ]);
            }
        });

        // Register scheduled cleanup tasks (Laravel 11+ style)
        $this->registerScheduledCleanup();

        // Register event listeners for notifications
        Event::listen(
            \RiloArbabillah\LaravelCrowdSec\Events\IpBlocked::class,
            \RiloArbabillah\LaravelCrowdSec\Listeners\SendSecurityAlert::class
        );
    }

    /**
     * Register scheduled cleanup tasks.
     * Uses callAfterResolving for Laravel 11+ auto-registration.
     * For Laravel 10, users should add to app/Console/Kernel.php:
     *   $schedule->command('crowdsec:cleanup --expired')->daily();
     *   $schedule->command('crowdsec:cleanup --old-events')->weekly();
     *   $schedule->command('crowdsec:cleanup --old-behaviors')->weekly();
     *   $schedule->command('crowdsec:cleanup --audit-logs')->daily();
     *   $schedule->command('crowdsec:cleanup --decay-scores')->hourly();
     */
    protected function registerScheduledCleanup(): void
    {
        $this->callAfterResolving(Schedule::class, function (Schedule $schedule) {
            // Clean up expired bans daily
            $schedule->command('crowdsec:cleanup --expired')
                ->daily()
                ->withoutOverlapping()
                ->onOneServer()
                ->description('CrowdSec: cleanup expired bans');

            // Clean up old events weekly
            $schedule->command('crowdsec:cleanup --old-events')
                ->weekly()
                ->withoutOverlapping()
                ->onOneServer()
                ->description('CrowdSec: cleanup old security events');

            // Clean up old behavior records weekly
            $schedule->command('crowdsec:cleanup --old-behaviors')
                ->weekly()
                ->withoutOverlapping()
                ->onOneServer()
                ->description('CrowdSec: cleanup old behavior records');

            // Clean up audit logs past the retention period daily (no-op unless audit is enabled)
            $schedule->command('crowdsec:cleanup --audit-logs')
                ->daily()
                ->withoutOverlapping()
                ->onOneServer()
                ->description('CrowdSec: cleanup audit logs past retention');

            // Decay threat scores hourly so stray hits do not accumulate forever
            $schedule->command('crowdsec:cleanup --decay-scores')
                ->hourly()
                ->withoutOverlapping()
                ->onOneServer()
                ->description('CrowdSec: decay IP threat scores');

            // Purge expired whitelist entries daily
            $schedule->command('crowdsec:whitelist purge-expired')
                ->daily()
                ->withoutOverlapping()
                ->onOneServer()
                ->description('CrowdSec: purge expired whitelist entries');
        });
    }
}
