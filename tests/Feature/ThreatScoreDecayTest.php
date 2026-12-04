<?php

namespace RiloArbabillah\LaravelCrowdSec\Tests\Feature;

use Illuminate\Console\Scheduling\Schedule;
use RiloArbabillah\LaravelCrowdSec\Models\IpBehavior;
use RiloArbabillah\LaravelCrowdSec\Tests\PackageTestCase;

class ThreatScoreDecayTest extends PackageTestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('crowdsec-scenarios.enabled', true);
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->loadMigrationsFrom(__DIR__ . '/../../src/Database/Migrations');
    }

    protected function behaviorWithScore(string $ip, float $score): IpBehavior
    {
        $behavior = IpBehavior::getOrCreate($ip);
        $behavior->forceFill(['threat_score' => $score])->save();

        return $behavior;
    }

    protected function score(string $ip): float
    {
        return (float) IpBehavior::where('ip', $ip)->value('threat_score');
    }

    public function test_default_decay_rate_is_five_per_hour(): void
    {
        $this->assertSame(5, config('crowdsec-scenarios.behavior.threat_score_decay_per_hour'));
    }

    public function test_one_step_subtracts_the_amount(): void
    {
        $this->behaviorWithScore('10.9.0.1', 12);

        $affected = IpBehavior::decayAllScores(5);

        $this->assertSame(1, $affected);
        $this->assertEquals(7.0, $this->score('10.9.0.1'));
    }

    public function test_score_never_goes_below_zero(): void
    {
        $this->behaviorWithScore('10.9.0.2', 3);

        IpBehavior::decayAllScores(5);

        $this->assertEquals(0.0, $this->score('10.9.0.2'));
    }

    public function test_zero_score_row_is_untouched(): void
    {
        $behavior = $this->behaviorWithScore('10.9.0.3', 0);
        $behavior->forceFill(['updated_at' => now()->subDays(3)])->save();
        $before = IpBehavior::where('ip', '10.9.0.3')->value('updated_at');

        $affected = IpBehavior::decayAllScores(5);

        $this->assertSame(0, $affected);
        $this->assertEquals(0.0, $this->score('10.9.0.3'));
        $this->assertEquals($before, IpBehavior::where('ip', '10.9.0.3')->value('updated_at'));
    }

    public function test_recently_active_ip_still_decays(): void
    {
        $behavior = $this->behaviorWithScore('10.9.0.4', 20);
        $behavior->forceFill(['last_activity' => now()])->save();

        IpBehavior::decayAllScores(5);

        $this->assertEquals(15.0, $this->score('10.9.0.4'));
    }

    public function test_decay_does_not_touch_last_activity(): void
    {
        $at = now()->subMinutes(10)->startOfSecond();
        $this->behaviorWithScore('10.9.0.5', 20)->forceFill(['last_activity' => $at])->save();

        IpBehavior::decayAllScores(5);

        $this->assertTrue(IpBehavior::where('ip', '10.9.0.5')->first()->last_activity->equalTo($at));
    }

    public function test_zero_or_negative_amount_disables_decay(): void
    {
        $this->behaviorWithScore('10.9.0.6', 12);

        $this->assertSame(0, IpBehavior::decayAllScores(0));
        $this->assertSame(0, IpBehavior::decayAllScores(-5));
        $this->assertEquals(12.0, $this->score('10.9.0.6'));
    }

    public function test_command_decays_scores_using_config_rate(): void
    {
        config(['crowdsec-scenarios.behavior.threat_score_decay_per_hour' => 4]);
        $this->behaviorWithScore('10.9.1.1', 12);
        $this->behaviorWithScore('10.9.1.2', 2);
        $this->behaviorWithScore('10.9.1.3', 0);

        $this->artisan('crowdsec:cleanup --decay-scores')->assertSuccessful();

        $this->assertEquals(8.0, $this->score('10.9.1.1'));
        $this->assertEquals(0.0, $this->score('10.9.1.2'));
        $this->assertEquals(0.0, $this->score('10.9.1.3'));
    }

    public function test_command_with_rate_zero_changes_nothing(): void
    {
        config(['crowdsec-scenarios.behavior.threat_score_decay_per_hour' => 0]);
        $this->behaviorWithScore('10.9.1.4', 12);

        $this->artisan('crowdsec:cleanup --decay-scores')->assertSuccessful();

        $this->assertEquals(12.0, $this->score('10.9.1.4'));
    }

    public function test_command_dry_run_changes_nothing(): void
    {
        $this->behaviorWithScore('10.9.1.5', 12);

        $this->artisan('crowdsec:cleanup --decay-scores --dry-run')
            ->expectsOutputToContain('[DRY RUN] Would decay')
            ->assertSuccessful();

        $this->assertEquals(12.0, $this->score('10.9.1.5'));
    }

    public function test_default_cleanup_does_not_decay_scores(): void
    {
        $this->behaviorWithScore('10.9.1.6', 12);

        $this->artisan('crowdsec:cleanup')->assertSuccessful();

        $this->assertEquals(12.0, $this->score('10.9.1.6'));
    }

    public function test_hourly_decay_is_scheduled(): void
    {
        $event = collect($this->app->make(Schedule::class)->events())
            ->first(fn ($event) => str_contains((string) $event->command, 'crowdsec:cleanup --decay-scores'));

        $this->assertNotNull($event);
        $this->assertSame('0 * * * *', $event->expression);
        $this->assertTrue($event->withoutOverlapping);
        $this->assertTrue($event->onOneServer);
        $this->assertNotEmpty($event->description);
    }
}
