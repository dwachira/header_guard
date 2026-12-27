<?php

declare(strict_types=1);

namespace Drupal\Tests\header_guard\Functional;

use Drupal\Tests\BrowserTestBase;

/**
 * Tests the headers on real responses and the settings form.
 *
 * @group header_guard
 */
final class HeaderGuardTest extends BrowserTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['header_guard'];

  /**
   * {@inheritdoc}
   */
  protected $defaultTheme = 'stark';

  /**
   * The default settings produce the expected headers.
   */
  public function testDefaultHeadersAreSent(): void {
    $this->drupalGet('<front>');
    $session = $this->assertSession();
    $session->responseHeaderEquals('X-Frame-Options', 'SAMEORIGIN');
    $session->responseHeaderEquals('X-Content-Type-Options', 'nosniff');
    $session->responseHeaderEquals('Referrer-Policy', 'strict-origin-when-cross-origin');
    $session->responseHeaderEquals('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    $session->responseHeaderEquals('Cross-Origin-Opener-Policy', 'same-origin');
    // The test site runs over plain HTTP, where HSTS must not be sent.
    $session->responseHeaderDoesNotExist('Strict-Transport-Security');
  }

  /**
   * An administrator can change the headers and the change shows at once.
   */
  public function testAdministratorCanChangeHeaders(): void {
    $this->drupalLogin($this->drupalCreateUser(['administer header guard']));
    $this->drupalGet('admin/config/system/header-guard');
    $this->submitForm([
      'x_frame_options' => 'DENY',
      'csp_enabled' => TRUE,
      'csp_policy' => "default-src 'self'",
    ], 'Save configuration');
    $this->assertSession()->pageTextContains('The configuration options have been saved.');

    $this->drupalGet('<front>');
    $this->assertSession()->responseHeaderEquals('X-Frame-Options', 'DENY');
    $this->assertSession()->responseHeaderEquals('Content-Security-Policy-Report-Only', "default-src 'self'");
  }

  /**
   * Bad settings are refused with a clear message.
   */
  public function testValidation(): void {
    $this->drupalLogin($this->drupalCreateUser(['administer header guard']));
    $this->drupalGet('admin/config/system/header-guard');
    $this->submitForm([
      'hsts_preload' => TRUE,
      'hsts_max_age' => 600,
    ], 'Save configuration');
    $this->assertSession()->pageTextContains('Preload needs a max age of at least 31536000 seconds');
  }

  /**
   * Excluded paths get no headers from this module.
   */
  public function testExcludedPaths(): void {
    $this->config('header_guard.settings')->set('exclude_paths', '/user/*')->save();
    $this->drupalGet('user/login');
    $this->assertSession()->responseHeaderDoesNotExist('Permissions-Policy');
  }

  /**
   * People without the permission cannot open the settings.
   */
  public function testSettingsNeedPermission(): void {
    $this->drupalLogin($this->drupalCreateUser());
    $this->drupalGet('admin/config/system/header-guard');
    $this->assertSession()->statusCodeEquals(403);
  }

}
