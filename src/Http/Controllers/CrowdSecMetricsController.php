<?php

namespace RiloArbabillah\LaravelCrowdSec\Http\Controllers;

use Illuminate\Http\Response;
use Illuminate\Routing\Controller;
use Illuminate\Support\Facades\Cache;
use RiloArbabillah\LaravelCrowdSec\Models\BlockedIp;
use RiloArbabillah\LaravelCrowdSec\Models\IpBehavior;
use RiloArbabillah\LaravelCrowdSec\Models\SecurityEvent;

class CrowdSecMetricsController extends Controller
{
    /**
     * GET /crowdsec/metrics — Prometheus/OpenMetrics endpoint
     *
     * The body is cached for `metrics.cache_seconds` (default 15) because
     * every scrape aggregates whole tables.
     */
    public function __invoke(): Response
    {
        $ttl = (int) config('crowdsec-scenarios.metrics.cache_seconds', 15);

        $body = $ttl > 0
            ? Cache::remember('crowdsec:metrics:body', $ttl, fn (): string => $this->render())
            : $this->render();

        return response(
            $body,
            200,
            ['Content-Type' => 'text/plain; version=0.0.4; charset=utf-8']
        );
    }

    protected function render(): string
    {
        $lines = [];

        // -- threats_total (gauge: rows are purged by retention) --
        $lines[] = '# HELP crowdsec_threats_total Total number of threats detected';
        $lines[] = '# TYPE crowdsec_threats_total gauge';

        $threatsByType = SecurityEvent::query()
            ->selectRaw("event_type, severity, count(*) as total")
            ->groupBy('event_type', 'severity')
            ->get();

        foreach ($threatsByType as $row) {
            $type = $this->sanitizeLabel((string) $row->getAttribute('event_type'));
            $severity = $this->sanitizeLabel((string) $row->getAttribute('severity'));
            $total = (int) $row->getAttribute('total');
            $lines[] = "crowdsec_threats_total{type=\"{$type}\",severity=\"{$severity}\"} {$total}";
        }

        // -- blocked_ips_active (gauge) --
        $lines[] = '';
        $lines[] = '# HELP crowdsec_blocked_ips_active Number of currently active blocked IPs';
        $lines[] = '# TYPE crowdsec_blocked_ips_active gauge';
        $lines[] = 'crowdsec_blocked_ips_active ' . BlockedIp::active()->notExpired()->count();

        // -- blocked_ips_total (gauge: rows are purged by cleanup) --
        $lines[] = '';
        $lines[] = '# HELP crowdsec_blocked_ips_total Total number of IPs ever blocked';
        $lines[] = '# TYPE crowdsec_blocked_ips_total gauge';
        $lines[] = 'crowdsec_blocked_ips_total ' . BlockedIp::count();

        // -- tracked_ips (gauge) --
        $lines[] = '';
        $lines[] = '# HELP crowdsec_tracked_ips Number of IPs being tracked';
        $lines[] = '# TYPE crowdsec_tracked_ips gauge';
        $lines[] = 'crowdsec_tracked_ips ' . IpBehavior::count();

        // -- high_threat_ips (gauge) --
        $lines[] = '';
        $lines[] = '# HELP crowdsec_high_threat_ips IPs with threat score above threshold';
        $lines[] = '# TYPE crowdsec_high_threat_ips gauge';
        $lines[] = 'crowdsec_high_threat_ips ' . IpBehavior::highThreat()->count();

        // -- threat_score_average (gauge) --
        $lines[] = '';
        $lines[] = '# HELP crowdsec_threat_score_average Average threat score across all tracked IPs';
        $lines[] = '# TYPE crowdsec_threat_score_average gauge';
        $avg = IpBehavior::avg('threat_score') ?? 0;
        $lines[] = 'crowdsec_threat_score_average ' . round((float) $avg, 2);

        // -- events_today (gauge) --
        $lines[] = '';
        $lines[] = '# HELP crowdsec_events_today Number of security events today';
        $lines[] = '# TYPE crowdsec_events_today gauge';
        $lines[] = 'crowdsec_events_today ' . SecurityEvent::where('created_at', '>=', now()->startOfDay())->count();

        // -- events_this_hour (gauge) --
        $lines[] = '';
        $lines[] = '# HELP crowdsec_events_this_hour Number of security events in the last hour';
        $lines[] = '# TYPE crowdsec_events_this_hour gauge';
        $lines[] = 'crowdsec_events_this_hour ' . SecurityEvent::where('created_at', '>=', now()->subHour())->count();

        // -- middleware_failed (counter) --
        // Incremented by CrowdSecProtection whenever the middleware errors and
        // fails open. A non-zero value means protection was skipped.
        $lines[] = '';
        $lines[] = '# HELP crowdsec_middleware_failed_total Number of times the middleware failed open';
        $lines[] = '# TYPE crowdsec_middleware_failed_total counter';
        $lines[] = 'crowdsec_middleware_failed_total ' . (int) Cache::get('crowdsec:middleware_failed', 0);

        $lines[] = '';

        return implode("\n", $lines);
    }

    protected function sanitizeLabel(string $value): string
    {
        return preg_replace('/[^a-zA-Z0-9_]/', '_', $value);
    }
}
