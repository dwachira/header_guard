<?php

declare(strict_types=1);

namespace Drupal\header_guard\Form;

use Drupal\Component\Utility\Html;
use Drupal\Core\Form\ConfigFormBase;
use Drupal\Core\Form\FormStateInterface;
use Drupal\header_guard\HeaderBuilder;

/**
 * Settings form at /admin/config/system/header-guard.
 */
final class SettingsForm extends ConfigFormBase {

  /**
   * {@inheritdoc}
   */
  public function getFormId(): string {
    return 'header_guard_settings';
  }

  /**
   * {@inheritdoc}
   */
  protected function getEditableConfigNames(): array {
    return ['header_guard.settings'];
  }

  /**
   * {@inheritdoc}
   */
  public function buildForm(array $form, FormStateInterface $form_state): array {
    $config = $this->config('header_guard.settings');

    $form['enabled'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Send security headers'),
      '#description' => $this->t('Switch off to stop every header below without losing the settings.'),
      '#default_value' => $config->get('enabled'),
    ];

    $form['preview'] = [
      '#type' => 'item',
      '#title' => $this->t('Headers sent on HTTPS pages with the saved settings'),
      '#markup' => $this->preview($config->get() ?? []),
    ];

    $form['hsts'] = [
      '#type' => 'details',
      '#title' => $this->t('Strict Transport Security (HSTS)'),
      '#description' => $this->t('Tells browsers to use HTTPS only. Sent on HTTPS responses only. Make sure the whole site works over HTTPS before switching this on.'),
      '#open' => TRUE,
    ];
    $form['hsts']['hsts_enabled'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Send Strict-Transport-Security'),
      '#default_value' => $config->get('hsts.enabled'),
    ];
    $form['hsts']['hsts_max_age'] = [
      '#type' => 'number',
      '#title' => $this->t('Max age in seconds'),
      '#min' => 0,
      '#default_value' => $config->get('hsts.max_age'),
      '#description' => $this->t('31536000 is one year.'),
    ];
    $form['hsts']['hsts_include_subdomains'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Include subdomains'),
      '#default_value' => $config->get('hsts.include_subdomains'),
    ];
    $form['hsts']['hsts_preload'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Preload'),
      '#description' => $this->t('Only tick this if you intend to submit the domain to hstspreload.org. Removal from browser preload lists takes months.'),
      '#default_value' => $config->get('hsts.preload'),
    ];

    $form['browser'] = [
      '#type' => 'details',
      '#title' => $this->t('Framing, sniffing, referrer and browser features'),
      '#open' => TRUE,
    ];
    $form['browser']['x_frame_options'] = [
      '#type' => 'select',
      '#title' => $this->t('X-Frame-Options'),
      '#options' => [
        '' => $this->t('Do not send'),
        'SAMEORIGIN' => 'SAMEORIGIN',
        'DENY' => 'DENY',
      ],
      '#default_value' => $config->get('x_frame_options'),
      '#description' => $this->t('Stops other sites from framing these pages, which blocks clickjacking.'),
    ];
    $form['browser']['x_content_type_options'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Send X-Content-Type-Options: nosniff'),
      '#default_value' => $config->get('x_content_type_options'),
    ];
    $form['browser']['referrer_policy'] = [
      '#type' => 'select',
      '#title' => $this->t('Referrer-Policy'),
      '#options' => $this->options(HeaderBuilder::REFERRER_POLICIES),
      '#default_value' => $config->get('referrer_policy'),
    ];
    $form['browser']['permissions_policy'] = [
      '#type' => 'textfield',
      '#title' => $this->t('Permissions-Policy'),
      '#maxlength' => 1024,
      '#default_value' => $config->get('permissions_policy'),
      '#description' => $this->t('Browser features this site may use. For example camera=(), microphone=(), geolocation=() turns all three off. Leave empty to send nothing.'),
    ];
    $form['browser']['cross_origin_opener_policy'] = [
      '#type' => 'select',
      '#title' => $this->t('Cross-Origin-Opener-Policy'),
      '#options' => $this->options(HeaderBuilder::OPENER_POLICIES),
      '#default_value' => $config->get('cross_origin_opener_policy'),
    ];

    $form['csp'] = [
      '#type' => 'details',
      '#title' => $this->t('Content Security Policy'),
      '#description' => $this->t('Limits where scripts, styles and other resources may load from. Start in report-only mode and check the browser console for violations before enforcing.'),
      '#open' => (bool) $config->get('content_security_policy.enabled'),
    ];
    $form['csp']['csp_enabled'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Send a Content Security Policy'),
      '#default_value' => $config->get('content_security_policy.enabled'),
    ];
    $form['csp']['csp_report_only'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Report only, do not enforce'),
      '#default_value' => $config->get('content_security_policy.report_only'),
    ];
    $form['csp']['csp_policy'] = [
      '#type' => 'textarea',
      '#title' => $this->t('Policy'),
      '#rows' => 4,
      '#default_value' => $config->get('content_security_policy.policy'),
      '#description' => $this->t('Directives separated by semicolons. Line breaks are turned into spaces.'),
    ];

    $form['exclude_paths'] = [
      '#type' => 'textarea',
      '#title' => $this->t('Paths that get no headers'),
      '#rows' => 3,
      '#default_value' => $config->get('exclude_paths'),
      '#description' => $this->t('One path per line, with * as a wildcard. For example /embed/*'),
    ];

    return parent::buildForm($form, $form_state);
  }

  /**
   * {@inheritdoc}
   */
  public function validateForm(array &$form, FormStateInterface $form_state): void {
    if ($form_state->getValue('hsts_preload')) {
      $problem = HeaderBuilder::preloadProblem(
        (int) $form_state->getValue('hsts_max_age'),
        (bool) $form_state->getValue('hsts_include_subdomains'),
      );
      if ($problem !== NULL) {
        $form_state->setErrorByName('hsts_preload', $problem);
      }
    }
    if ($form_state->getValue('csp_enabled')) {
      $policy = trim((string) $form_state->getValue('csp_policy'));
      if ($policy === '') {
        $form_state->setErrorByName('csp_policy', $this->t('Enter a policy, or switch the Content Security Policy off.'));
      }
      elseif (($bad = HeaderBuilder::findBadDirective($policy)) !== NULL) {
        $form_state->setErrorByName('csp_policy', $this->t('This directive does not look right: %directive', ['%directive' => $bad]));
      }
    }
    parent::validateForm($form, $form_state);
  }

  /**
   * {@inheritdoc}
   */
  public function submitForm(array &$form, FormStateInterface $form_state): void {
    $v = $form_state->getValues();
    $this->config('header_guard.settings')
      ->set('enabled', (bool) $v['enabled'])
      ->set('hsts', [
        'enabled' => (bool) $v['hsts_enabled'],
        'max_age' => max(0, (int) $v['hsts_max_age']),
        'include_subdomains' => (bool) $v['hsts_include_subdomains'],
        'preload' => (bool) $v['hsts_preload'],
      ])
      ->set('x_frame_options', (string) $v['x_frame_options'])
      ->set('x_content_type_options', (bool) $v['x_content_type_options'])
      ->set('referrer_policy', (string) $v['referrer_policy'])
      ->set('permissions_policy', trim((string) $v['permissions_policy']))
      ->set('cross_origin_opener_policy', (string) $v['cross_origin_opener_policy'])
      ->set('content_security_policy', [
        'enabled' => (bool) $v['csp_enabled'],
        'report_only' => (bool) $v['csp_report_only'],
        'policy' => trim((string) $v['csp_policy']),
      ])
      ->set('exclude_paths', trim((string) $v['exclude_paths']))
      ->save();
    parent::submitForm($form, $form_state);
  }

  /**
   * Builds select options from a list of header values.
   */
  private function options(array $values): array {
    $options = [];
    foreach ($values as $value) {
      $options[$value] = $value === '' ? $this->t('Do not send') : $value;
    }
    return $options;
  }

  /**
   * Shows the headers the saved settings produce.
   */
  private function preview(array $settings): string {
    $headers = HeaderBuilder::build($settings, TRUE);
    if ($headers === []) {
      return '<p>' . $this->t('None. Header Guard is switched off.') . '</p>';
    }
    $lines = [];
    foreach ($headers as $name => $value) {
      $lines[] = Html::escape($name . ': ' . $value);
    }
    return '<pre>' . implode("\n", $lines) . '</pre>';
  }

}
