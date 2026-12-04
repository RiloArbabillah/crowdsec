<?php

namespace RiloArbabillah\LaravelCrowdSec\Tests\Feature;

use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Http;
use RiloArbabillah\LaravelCrowdSec\Services\GeoIpService;
use RiloArbabillah\LaravelCrowdSec\Tests\PackageTestCase;

class GeoIpFailureCacheTest extends PackageTestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        Cache::flush();
        Config::set('crowdsec-scenarios.geoip.provider', 'ip-api');
    }

    protected function tearDown(): void
    {
        Carbon::setTestNow();

        parent::tearDown();
    }

    public function test_geoip_failure_is_retried_after_short_negative_cache(): void
    {
        Carbon::setTestNow('2026-01-01 00:00:00');

        Http::fake(['ip-api.com/*' => Http::sequence()
            ->push([], 500)
            ->push([
                'status' => 'success',
                'country' => 'United States',
                'countryCode' => 'US',
            ])]);

        $geoip = new GeoIpService();
        $this->assertNull($geoip->lookup('8.8.8.8')['country']);

        Carbon::setTestNow(Carbon::now()->addMinutes(6));

        $this->assertSame('United States', $geoip->lookup('8.8.8.8')['country']);
    }

    public function test_geoip_failure_is_not_retried_within_negative_cache_window(): void
    {
        Http::fake(['ip-api.com/*' => Http::response([], 500)]);

        $geoip = new GeoIpService();
        $geoip->lookup('8.8.8.8');
        $geoip->lookup('8.8.8.8');

        Http::assertSentCount(1);
    }

    public function test_geoip_success_is_served_from_cache(): void
    {
        Http::fake(['ip-api.com/*' => Http::response([
            'status' => 'success',
            'country' => 'United States',
            'countryCode' => 'US',
        ])]);

        $geoip = new GeoIpService();
        $geoip->lookup('8.8.8.8');
        $result = $geoip->lookup('8.8.8.8');

        $this->assertSame('United States', $result['country']);
        Http::assertSentCount(1);
    }
}
