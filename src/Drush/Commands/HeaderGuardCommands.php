<?php

declare(strict_types=1);

namespace Drupal\header_guard\Drush\Commands;

use Consolidation\OutputFormatters\StructuredData\RowsOfFields;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\header_guard\HeaderBuilder;
use Drush\Attributes as CLI;
use Drush\Commands\DrushCommands;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\GuzzleException;
use Symfony\Component\DependencyInjection\ContainerInterface;

/**
 * Drush commands for Header Guard.
 */
final class HeaderGuardCommands extends DrushCommands {

  /**
   * Headers a well-protected site should send.
   */
  private const EXPECTED = [
    'Strict-Transport-Security',
    'Content-Security-Policy',
    'X-Frame-Options',
    'X-Content-Type-Options',
    'Referrer-Policy',
    'Permissions-Policy',
    'Cross-Origin-Opener-Policy',
  ];

  public function __construct(
    private readonly ConfigFactoryInterface $configFactory,
    private readonly ClientInterface $httpClient,
  ) {
    parent::__construct();
  }

  /**
   * Creates the command class from the container.
   */
  public static function create(ContainerInterface $container): self {
    return new self($container->get('config.factory'), $container->get('http_client'));
  }

  /**
   * Lists the headers the current settings send.
   */
  #[CLI\Command(name: 'header-guard:list', aliases: ['hg-list'])]
  #[CLI\Option(name: 'insecure', description: 'Show what plain HTTP responses get, which leaves out HSTS.')]
  #[CLI\FieldLabels(labels: ['header' => 'Header', 'value' => 'Value'])]
  #[CLI\Usage(name: 'drush header-guard:list', description: 'Show the headers sent on HTTPS pages.')]
  public function list(array $options = ['insecure' => FALSE, 'format' => 'table']): RowsOfFields {
    $settings = $this->configFactory->get('header_guard.settings')->get() ?? [];
    $rows = [];
    foreach (HeaderBuilder::build($settings, !$options['insecure']) as $header => $value) {
      $rows[] = ['header' => $header, 'value' => $value];
    }
    return new RowsOfFields($rows);
  }

  /**
   * Fetches a URL and reports which security headers it sends.
   */
  #[CLI\Command(name: 'header-guard:check', aliases: ['hg-check'])]
  #[CLI\Argument(name: 'url', description: 'Page to check, including https://')]
  #[CLI\FieldLabels(labels: ['header' => 'Header', 'status' => 'Status', 'value' => 'Value'])]
  #[CLI\Usage(name: 'drush header-guard:check https://example.org', description: 'Audit the headers of any site.')]
  public function check(string $url, array $options = ['format' => 'table']): RowsOfFields {
    if (!preg_match('#^https?://#i', $url)) {
      throw new \InvalidArgumentException('Give a full URL starting with http:// or https://');
    }
    try {
      $response = $this->httpClient->request('GET', $url, [
        'allow_redirects' => TRUE,
        'http_errors' => FALSE,
        'timeout' => 15,
      ]);
    }
    catch (GuzzleException $e) {
      throw new \RuntimeException('Could not fetch ' . $url . '. ' . $e->getMessage());
    }
    $rows = [];
    $missing = 0;
    foreach (self::EXPECTED as $header) {
      $value = $response->getHeaderLine($header);
      if ($value === '' && $header === 'Content-Security-Policy') {
        $value = $response->getHeaderLine('Content-Security-Policy-Report-Only');
        $status = $value === '' ? 'missing' : 'report only';
      }
      else {
        $status = $value === '' ? 'missing' : 'present';
      }
      if ($status === 'missing') {
        $missing++;
      }
      $rows[] = ['header' => $header, 'status' => $status, 'value' => $value];
    }
    $this->logger()->notice(sprintf('%d of %d recommended headers present on %s', count(self::EXPECTED) - $missing, count(self::EXPECTED), $url));
    return new RowsOfFields($rows);
  }

}
