<?php

declare(strict_types=1);

namespace Drupal\Tests\header_guard\Unit;

use Drupal\header_guard\HeaderBuilder;
use Drupal\Tests\UnitTestCase;

/**
 * Tests the rules that turn settings into headers.
 *
 * @coversDefaultClass \Drupal\header_guard\HeaderBuilder
 * @group header_guard
 */
final class HeaderBuilderTest extends UnitTestCase {

  /**
   * A typical hardened configuration.
   */
  private function defaults(): array {
    return [
      'enabled' => TRUE,
      'hsts' => [
        'enabled' => TRUE,
        'max_age' => 31536000,
        'include_subdomains' => TRUE,
        'preload' => FALSE,
      ],
      'x_frame_options' => 'SAMEORIGIN',
      'x_content_type_options' => TRUE,
      'referrer_policy' => 'strict-origin-when-cross-origin',
      'permissions_policy' => 'camera=(), microphone=(), geolocation=()',
      'cross_origin_opener_policy' => 'same-origin',
      'content_security_policy' => [
        'enabled' => FALSE,
        'report_only' => TRUE,
        'policy' => "default-src 'self'",
      ],
      'exclude_paths' => '',
    ];
  }

  /**
   * @covers ::build
   */
  public function testDefaultsOverHttps(): void {
    $this->assertSame([
      'Strict-Transport-Security' => 'max-age=31536000; includeSubDomains',
      'X-Frame-Options' => 'SAMEORIGIN',
      'X-Content-Type-Options' => 'nosniff',
      'Referrer-Policy' => 'strict-origin-when-cross-origin',
      'Permissions-Policy' => 'camera=(), microphone=(), geolocation=()',
      'Cross-Origin-Opener-Policy' => 'same-origin',
    ], HeaderBuilder::build($this->defaults(), TRUE));
  }

  /**
   * @covers ::build
   */
  public function testNoHstsOverPlainHttp(): void {
    $this->assertArrayNotHasKey('Strict-Transport-Security', HeaderBuilder::build($this->defaults(), FALSE));
  }

  /**
   * @covers ::build
   */
  public function testMasterSwitchSendsNothing(): void {
    $settings = $this->defaults();
    $settings['enabled'] = FALSE;
    $this->assertSame([], HeaderBuilder::build($settings, TRUE));
  }

  /**
   * @covers ::build
   */
  public function testPreloadIsAppended(): void {
    $settings = $this->defaults();
    $settings['hsts']['preload'] = TRUE;
    $this->assertSame('max-age=31536000; includeSubDomains; preload', HeaderBuilder::build($settings, TRUE)['Strict-Transport-Security']);
  }

  /**
   * @covers ::build
   */
  public function testCspReportOnlyAndEnforced(): void {
    $settings = $this->defaults();
    $settings['content_security_policy']['enabled'] = TRUE;
    $settings['content_security_policy']['policy'] = "default-src 'self';\n  img-src 'self' data:";
    $headers = HeaderBuilder::build($settings, TRUE);
    $this->assertSame("default-src 'self'; img-src 'self' data:", $headers['Content-Security-Policy-Report-Only']);
    $this->assertArrayNotHasKey('Content-Security-Policy', $headers);

    $settings['content_security_policy']['report_only'] = FALSE;
    $headers = HeaderBuilder::build($settings, TRUE);
    $this->assertArrayHasKey('Content-Security-Policy', $headers);
    $this->assertArrayNotHasKey('Content-Security-Policy-Report-Only', $headers);
  }

  /**
   * @covers ::build
   */
  public function testUnknownOrEmptyValuesAreNotSent(): void {
    $settings = $this->defaults();
    $settings['x_frame_options'] = 'ALLOW-FROM https://example.org';
    $settings['referrer_policy'] = 'unsafe-url';
    $settings['permissions_policy'] = '   ';
    $settings['cross_origin_opener_policy'] = '';
    $headers = HeaderBuilder::build($settings, TRUE);
    $this->assertArrayNotHasKey('X-Frame-Options', $headers);
    $this->assertArrayNotHasKey('Referrer-Policy', $headers);
    $this->assertArrayNotHasKey('Permissions-Policy', $headers);
    $this->assertArrayNotHasKey('Cross-Origin-Opener-Policy', $headers);
  }

  /**
   * @covers ::findBadDirective
   */
  public function testFindBadDirective(): void {
    $this->assertNull(HeaderBuilder::findBadDirective("default-src 'self'; upgrade-insecure-requests;"));
    $this->assertSame("'self' default-src", HeaderBuilder::findBadDirective("'self' default-src"));
  }

  /**
   * @covers ::preloadProblem
   */
  public function testPreloadProblem(): void {
    $this->assertNull(HeaderBuilder::preloadProblem(31536000, TRUE));
    $this->assertNotNull(HeaderBuilder::preloadProblem(86400, TRUE));
    $this->assertNotNull(HeaderBuilder::preloadProblem(31536000, FALSE));
  }

}
