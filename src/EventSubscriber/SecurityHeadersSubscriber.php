<?php

declare(strict_types=1);

namespace Drupal\header_guard\EventSubscriber;

use Drupal\Core\Cache\CacheableResponseInterface;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Path\PathMatcherInterface;
use Drupal\header_guard\HeaderBuilder;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Adds the configured security headers to every main response.
 */
final class SecurityHeadersSubscriber implements EventSubscriberInterface {

  public function __construct(
    private readonly ConfigFactoryInterface $configFactory,
    private readonly PathMatcherInterface $pathMatcher,
  ) {}

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    // Run after core's FinishResponseSubscriber, which sets its own
    // X-Frame-Options and X-Content-Type-Options, so these settings win.
    return [KernelEvents::RESPONSE => ['onResponse', -10]];
  }

  /**
   * Sets the headers on the response.
   */
  public function onResponse(ResponseEvent $event): void {
    if (!$event->isMainRequest()) {
      return;
    }
    $config = $this->configFactory->get('header_guard.settings');
    $response = $event->getResponse();

    // Cached pages must be rebuilt when the settings change.
    if ($response instanceof CacheableResponseInterface) {
      $response->addCacheableDependency($config);
    }

    $request = $event->getRequest();
    $exclude = trim((string) $config->get('exclude_paths'));
    if ($exclude !== '' && $this->pathMatcher->matchPath($request->getPathInfo(), $exclude)) {
      return;
    }

    foreach (HeaderBuilder::build($config->get() ?? [], $request->isSecure()) as $name => $value) {
      $response->headers->set($name, $value);
    }
  }

}
