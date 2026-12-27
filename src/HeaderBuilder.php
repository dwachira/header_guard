<?php

declare(strict_types=1);

namespace Drupal\header_guard;

/**
 * Turns Header Guard settings into HTTP response headers.
 *
 * Plain PHP with no Drupal services, so the rules are easy to unit test and
 * are shared by the response subscriber, the settings form and Drush.
 */
final class HeaderBuilder {

  /**
   * Values allowed for X-Frame-Options. An empty string sends nothing.
   */
  public const FRAME_OPTIONS = ['', 'SAMEORIGIN', 'DENY'];

  /**
   * Values allowed for Referrer-Policy. An empty string sends nothing.
   */
  public const REFERRER_POLICIES = [
    '',
    'no-referrer',
    'no-referrer-when-downgrade',
    'origin',
    'origin-when-cross-origin',
    'same-origin',
    'strict-origin',
    'strict-origin-when-cross-origin',
  ];

  /**
   * Values allowed for Cross-Origin-Opener-Policy. Empty sends nothing.
   */
  public const OPENER_POLICIES = ['', 'same-origin', 'same-origin-allow-popups', 'unsafe-none'];

  /**
   * HSTS preload lists require at least one year.
   */
  public const PRELOAD_MIN_AGE = 31536000;

  /**
   * Builds the headers to send.
   *
   * @param array $settings
   *   The header_guard.settings configuration.
   * @param bool $is_secure
   *   Whether the request came over HTTPS. HSTS is only sent when it did,
   *   because browsers ignore it over plain HTTP.
   *
   * @return array<string, string>
   *   Header values keyed by header name.
   */
  public static function build(array $settings, bool $is_secure): array {
    if (empty($settings['enabled'])) {
      return [];
    }
    $headers = [];

    $hsts = $settings['hsts'] ?? [];
    if ($is_secure && !empty($hsts['enabled'])) {
      $value = 'max-age=' . max(0, (int) ($hsts['max_age'] ?? 0));
      if (!empty($hsts['include_subdomains'])) {
        $value .= '; includeSubDomains';
      }
      if (!empty($hsts['preload'])) {
        $value .= '; preload';
      }
      $headers['Strict-Transport-Security'] = $value;
    }

    $frame = (string) ($settings['x_frame_options'] ?? '');
    if ($frame !== '' && in_array($frame, self::FRAME_OPTIONS, TRUE)) {
      $headers['X-Frame-Options'] = $frame;
    }

    if (!empty($settings['x_content_type_options'])) {
      $headers['X-Content-Type-Options'] = 'nosniff';
    }

    $referrer = (string) ($settings['referrer_policy'] ?? '');
    if ($referrer !== '' && in_array($referrer, self::REFERRER_POLICIES, TRUE)) {
      $headers['Referrer-Policy'] = $referrer;
    }

    $permissions = self::singleLine((string) ($settings['permissions_policy'] ?? ''));
    if ($permissions !== '') {
      $headers['Permissions-Policy'] = $permissions;
    }

    $opener = (string) ($settings['cross_origin_opener_policy'] ?? '');
    if ($opener !== '' && in_array($opener, self::OPENER_POLICIES, TRUE)) {
      $headers['Cross-Origin-Opener-Policy'] = $opener;
    }

    $csp = $settings['content_security_policy'] ?? [];
    $policy = self::singleLine((string) ($csp['policy'] ?? ''));
    if (!empty($csp['enabled']) && $policy !== '') {
      $name = !empty($csp['report_only']) ? 'Content-Security-Policy-Report-Only' : 'Content-Security-Policy';
      $headers[$name] = $policy;
    }

    return $headers;
  }

  /**
   * Checks that a Content Security Policy is made of well-formed directives.
   *
   * @return string|null
   *   NULL when the policy looks right, otherwise the first bad directive.
   */
  public static function findBadDirective(string $policy): ?string {
    foreach (explode(';', self::singleLine($policy)) as $directive) {
      $directive = trim($directive);
      if ($directive === '') {
        continue;
      }
      if (!preg_match('/^[a-z][a-z0-9-]*(\s+[^\s].*)?$/i', $directive)) {
        return $directive;
      }
    }
    return NULL;
  }

  /**
   * Returns the reason HSTS preload settings are unsafe, or NULL if they are fine.
   */
  public static function preloadProblem(int $max_age, bool $include_subdomains): ?string {
    if ($max_age < self::PRELOAD_MIN_AGE) {
      return 'Preload needs a max age of at least 31536000 seconds (one year).';
    }
    if (!$include_subdomains) {
      return 'Preload needs includeSubDomains to be switched on.';
    }
    return NULL;
  }

  /**
   * Collapses line breaks and repeated spaces, which are not allowed in headers.
   */
  private static function singleLine(string $value): string {
    return trim((string) preg_replace('/\s+/', ' ', $value));
  }

}
