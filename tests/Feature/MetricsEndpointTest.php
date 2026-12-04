<?php

namespace RiloArbabillah\LaravelCrowdSec\Tests\Feature;

use Orchestra\Testbench\TestCase;
use RiloArbabillah\LaravelCrowdSec\CrowdSecServiceProvider;
use RiloArbabillah\LaravelCrowdSec\Models\BlockedIp;
use RiloArbabillah\LaravelCrowdSec\Models\IpBehavior;
use RiloArbabillah\LaravelCrowdSec\Models\SecurityEvent;

class MetricsEndpointTest extends TestCase
{
    protected function getPackageProviders($app): array
    {
        return [CrowdSecServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set(
            'crowdsec-scenarios',
            require __DIR__ . '/../../config/crowdsec-scenarios.php'
        );
        $app['config']->set('crowdsec-scenarios.metrics.enabled', true);
        $app['config']->set('crowdsec-scenarios.metrics.middleware', []);

        $app['config']->set('database.default', 'testing');
        $app['config']->set('database.connections.testing', [
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->loadMigrationsFrom(__DIR__ . '/../../src/Database/Migrations');
    }

    public function test_metrics_active_gauge_excludes_expired_blocks_but_keeps_permanent(): void
    {
        $this->createBlockedIp(['ip' => '5.6.7.1', 'expires_at' => now()->subMinute()]);
        $this->createBlockedIp(['ip' => '5.6.7.2', 'expires_at' => now()->addHour()]);
        $this->createBlockedIp(['ip' => '5.6.7.3', 'expires_at' => null]);

        $content = $this->get('/crowdsec/metrics')->getContent();

        $this->assertStringContainsString('crowdsec_blocked_ips_active 2', $content);
        $this->assertStringContainsString('crowdsec_blocked_ips_total 3', $content);
    }

    public function test_metrics_endpoint_returns_200(): void
    {
        $response = $this->get('/crowdsec/metrics');
        $response->assertStatus(200);
    }

    public function test_metrics_route_uses_secure_default_middleware(): void
    {
        $config = require __DIR__ . '/../../config/crowdsec-scenarios.php';

        $this->assertSame(['web', 'auth', \Illuminate\Auth\Middleware\Authorize::class.':viewCrowdSec'], $config['metrics']['middleware']);
    }

    public function test_metrics_endpoint_returns_openmetrics_content_type(): void
    {
        $response = $this->get('/crowdsec/metrics');
        $response->assertHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
    }

    public function test_metrics_contains_threats_total(): void
    {
        $this->createSecurityEvent([
            'ip' => '1.2.3.4',
            'event_type' => 'sql_injection',
            'severity' => 'critical',
        ]);

        $response = $this->get('/crowdsec/metrics');
        $content = $response->getContent();

        $this->assertStringContainsString('# HELP crowdsec_threats_total', $content);
        $this->assertStringContainsString('# TYPE crowdsec_threats_total gauge', $content);
        $this->assertStringContainsString('crowdsec_threats_total{type="sql_injection",severity="critical"} 1', $content);
    }

    public function test_metrics_contains_blocked_ips_active(): void
    {
        $this->createBlockedIp([
            'ip' => '5.6.7.8',
            'reason' => 'test',
            'expires_at' => now()->addHour(),
        ]);

        $this->createBlockedIp([
            'ip' => '5.6.7.9',
            'reason' => 'inactive test',
            'expires_at' => now()->addHour(),
            'is_active' => false,
        ]);

        $response = $this->get('/crowdsec/metrics');
        $content = $response->getContent();

        $this->assertStringContainsString('# TYPE crowdsec_blocked_ips_active gauge', $content);
        $this->assertStringContainsString('crowdsec_blocked_ips_active 1', $content);
    }

    public function test_metrics_contains_blocked_ips_total(): void
    {
        $this->createBlockedIp(['ip' => '5.6.7.8']);
        $this->createBlockedIp(['ip' => '5.6.7.9']);

        $response = $this->get('/crowdsec/metrics');
        $content = $response->getContent();

        $this->assertStringContainsString('# TYPE crowdsec_blocked_ips_total gauge', $content);
        $this->assertStringContainsString('crowdsec_blocked_ips_total 2', $content);
    }

    public function test_metrics_contains_tracked_ips(): void
    {
        IpBehavior::create([
            'ip' => '9.8.7.6',
            'threat_score' => 25,
            'request_count' => 5,
        ]);

        $response = $this->get('/crowdsec/metrics');
        $content = $response->getContent();

        $this->assertStringContainsString('# TYPE crowdsec_tracked_ips gauge', $content);
        $this->assertStringContainsString('crowdsec_tracked_ips 1', $content);
    }

    public function test_metrics_contains_high_threat_ips(): void
    {
        $response = $this->get('/crowdsec/metrics');
        $content = $response->getContent();

        $this->assertStringContainsString('# TYPE crowdsec_high_threat_ips gauge', $content);
        $this->assertStringContainsString('crowdsec_high_threat_ips', $content);
    }

    public function test_metrics_contains_threat_score_average(): void
    {
        $response = $this->get('/crowdsec/metrics');
        $content = $response->getContent();

        $this->assertStringContainsString('# TYPE crowdsec_threat_score_average gauge', $content);
        $this->assertStringContainsString('crowdsec_threat_score_average', $content);
    }

    public function test_metrics_contains_events_today(): void
    {
        $response = $this->get('/crowdsec/metrics');
        $content = $response->getContent();

        $this->assertStringContainsString('# TYPE crowdsec_events_today gauge', $content);
        $this->assertStringContainsString('crowdsec_events_today', $content);
    }

    public function test_metrics_contains_events_this_hour(): void
    {
        $response = $this->get('/crowdsec/metrics');
        $content = $response->getContent();

        $this->assertStringContainsString('# TYPE crowdsec_events_this_hour gauge', $content);
        $this->assertStringContainsString('crowdsec_events_this_hour', $content);
    }

    public function test_metrics_labels_are_sanitized(): void
    {
        $this->createSecurityEvent([
            'ip' => '1.1.1.1',
            'event_type' => 'xss-attack/reflected',
            'severity' => 'high',
        ]);

        $response = $this->get('/crowdsec/metrics');
        $content = $response->getContent();

        // Slashes and hyphens should be replaced with underscores
        $this->assertStringContainsString('type="xss_attack_reflected"', $content);
    }

    public function test_metrics_with_empty_database(): void
    {
        $response = $this->get('/crowdsec/metrics');
        $content = $response->getContent();

        $this->assertStringContainsString('crowdsec_blocked_ips_active 0', $content);
        $this->assertStringContainsString('crowdsec_blocked_ips_total 0', $content);
        $this->assertStringContainsString('crowdsec_tracked_ips 0', $content);
        $this->assertStringContainsString('crowdsec_events_today 0', $content);
    }

    public function test_metrics_multiple_threat_types(): void
    {
        $this->createSecurityEvent([
            'ip' => '1.1.1.1',
            'event_type' => 'sql_injection',
            'severity' => 'critical',
        ]);
        $this->createSecurityEvent([
            'ip' => '2.2.2.2',
            'event_type' => 'xss',
            'severity' => 'high',
        ]);
        $this->createSecurityEvent([
            'ip' => '3.3.3.3',
            'event_type' => 'sql_injection',
            'severity' => 'critical',
        ]);

        $response = $this->get('/crowdsec/metrics');
        $content = $response->getContent();

        $this->assertStringContainsString('crowdsec_threats_total{type="sql_injection",severity="critical"} 2', $content);
        $this->assertStringContainsString('crowdsec_threats_total{type="xss",severity="high"} 1', $content);
    }

    private function createSecurityEvent(array $attributes = []): SecurityEvent
    {
        return SecurityEvent::create(array_merge([
            'ip' => '127.0.0.1',
            'event_type' => 'sql_injection',
            'severity' => 'high',
            'request_path' => '/test',
            'request_data' => ['source' => 'metrics-test'],
            'matched_patterns' => ['test-pattern'],
        ], $attributes));
    }

    private function createBlockedIp(array $attributes = []): BlockedIp
    {
        return BlockedIp::create(array_merge([
            'ip' => '127.0.0.1',
            'reason' => 'test block',
            'event_type' => 'manual',
            'expires_at' => now()->addHour(),
            'is_active' => true,
        ], $attributes));
    }
}
