<?php

namespace RiloArbabillah\LaravelCrowdSec\Tests\Feature;

use Illuminate\Http\Request;
use PHPUnit\Framework\Attributes\DataProvider;
use RiloArbabillah\LaravelCrowdSec\Services\CrowdSecService;
use RiloArbabillah\LaravelCrowdSec\Services\SecurityEventContextService;
use RiloArbabillah\LaravelCrowdSec\Tests\PackageTestCase;

class DirectoryBruteforceScopeTest extends PackageTestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('crowdsec-scenarios.enabled', true);
    }

    /**
     * @return list<array<string, mixed>>
     */
    protected function threats(Request $request): array
    {
        $service = new CrowdSecService($this->app->make(SecurityEventContextService::class));

        return $service->checkWafPatterns($request);
    }

    protected function hasDirectoryBruteforce(Request $request): bool
    {
        return in_array('directory_bruteforce', array_column($this->threats($request), 'type'), true);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function probePaths(): array
    {
        return [
            'root .env' => ['/.env'],
            'root wp-admin install' => ['/wp-admin/install.php'],
            'root phpmyadmin' => ['/phpmyadmin/'],
            'root .htaccess' => ['/.htaccess'],
            'root phpinfo' => ['/phpinfo.php'],
            'nested .env' => ['/app/.env'],
        ];
    }

    #[DataProvider('probePaths')]
    public function test_probe_paths_are_detected(string $path): void
    {
        $request = Request::create($path, 'GET', [], [], [], ['HTTP_USER_AGENT' => 'Mozilla/5.0']);

        $this->assertTrue($this->hasDirectoryBruteforce($request), "{$path} should be flagged");
    }

    public function test_normal_path_is_not_flagged(): void
    {
        $request = Request::create('/dashboard', 'GET', [], [], [], ['HTTP_USER_AGENT' => 'Mozilla/5.0']);

        $this->assertFalse($this->hasDirectoryBruteforce($request));
    }

    public function test_form_field_filename_is_not_flagged(): void
    {
        $request = Request::create('/documents', 'POST', ['filename' => 'backup.sql'], [], [], ['HTTP_USER_AGENT' => 'Mozilla/5.0']);

        $this->assertFalse($this->hasDirectoryBruteforce($request));
    }

    public function test_legitimate_tooling_routes_are_not_flagged(): void
    {
        foreach (['/telescope/requests', '/_profiler/abc123', '/debug/routes'] as $path) {
            $request = Request::create($path, 'GET', [], [], [], ['HTTP_USER_AGENT' => 'Mozilla/5.0']);

            $this->assertFalse($this->hasDirectoryBruteforce($request), $path);
        }
    }

    public function test_body_text_mentioning_probe_path_is_not_flagged(): void
    {
        $request = Request::create('/comments', 'POST', ['body' => 'see /wp-admin/ page'], [], [], ['HTTP_USER_AGENT' => 'Mozilla/5.0']);

        $this->assertFalse($this->hasDirectoryBruteforce($request));
    }

    public function test_query_probe_is_still_flagged(): void
    {
        foreach (['/?f=backup.sql', '/index.php?file=/.env'] as $uri) {
            $request = Request::create($uri, 'GET', [], [], [], ['HTTP_USER_AGENT' => 'Mozilla/5.0']);

            $this->assertTrue($this->hasDirectoryBruteforce($request), $uri);
        }
    }

    public function test_cookie_value_is_not_flagged(): void
    {
        $request = Request::create('/dashboard', 'GET', [], ['last_export' => 'data.bak'], [], ['HTTP_USER_AGENT' => 'Mozilla/5.0']);

        $this->assertFalse($this->hasDirectoryBruteforce($request));
    }

    public function test_jwt_claim_is_not_flagged_as_directory_bruteforce(): void
    {
        $b64 = static fn (array $data): string => rtrim(strtr(base64_encode((string) json_encode($data)), '+/', '-_'), '=');
        $jwt = $b64(['alg' => 'none']) . '.' . $b64(['file' => 'backup.sql']) . '.sig';
        $request = Request::create('/dashboard', 'GET', [], [], [], [
            'HTTP_USER_AGENT' => 'Mozilla/5.0',
            'HTTP_AUTHORIZATION' => "Bearer {$jwt}",
        ]);

        $types = array_column($this->threats($request), 'type');

        $this->assertNotContains('directory_bruteforce', $types);
        $this->assertNotContains('jwt_payload_directory_bruteforce', $types);
    }
}
