<?php

namespace RiloArbabillah\LaravelCrowdSec\Tests\Feature;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Notification;
use PHPUnit\Framework\Attributes\DataProvider;
use RiloArbabillah\LaravelCrowdSec\Events\IpBlocked;
use RiloArbabillah\LaravelCrowdSec\Listeners\SendSecurityAlert;
use RiloArbabillah\LaravelCrowdSec\Notifications\SecurityAlertNotification;
use RiloArbabillah\LaravelCrowdSec\Tests\PackageTestCase;

class SecurityAlertSeverityTest extends PackageTestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        Notification::fake();
        Cache::flush();
        Config::set('crowdsec-scenarios.notifications', [
            'enabled' => true,
            'severity_threshold' => 'high',
            'recipients' => ['admin@example.com'],
            'rate_limit_minutes' => 5,
        ]);
    }

    private function handle(string $eventType): void
    {
        (new SendSecurityAlert())->handle(new IpBlocked('10.9.0.1', 'Blocked', 60, 1, $eventType));
    }

    public static function alertingTypes(): array
    {
        return [
            'honeypot' => ['honeypot_trap'],
            'behavior' => ['behavior_threshold'],
            'login' => ['login_threshold'],
            'scenario' => ['sql_injection'],
        ];
    }

    #[DataProvider('alertingTypes')]
    public function test_alert_is_sent(string $eventType): void
    {
        $this->handle($eventType);

        Notification::assertSentOnDemand(SecurityAlertNotification::class);
    }

    public static function silentTypes(): array
    {
        return [
            'manual' => ['manual'],
            'blocked_method' => ['blocked_method'],
        ];
    }

    #[DataProvider('silentTypes')]
    public function test_alert_is_not_sent(string $eventType): void
    {
        $this->handle($eventType);

        Notification::assertNothingSent();
    }

    public function test_behavior_threshold_respects_configured_behavior_severity(): void
    {
        Config::set('crowdsec-scenarios.behavior.severity', 'medium');

        $this->handle('behavior_threshold');

        Notification::assertNothingSent();
    }
}
