# Header Guard

A Drupal 10.3 and 11 module that adds HTTP security headers to every page and lets a site administrator tune them from one settings form, with no server configuration needed.

Browsers rely on these headers to block clickjacking, MIME sniffing, protocol downgrades, cross-site leaks and unwanted access to the camera, microphone and location. Many Drupal sites run without most of them because setting them means editing web server configuration that site builders cannot reach.

## Headers

| Header | Default | What it does |
|---|---|---|
| Strict-Transport-Security | `max-age=31536000`, HTTPS responses only | Makes browsers use HTTPS for the next year |
| X-Frame-Options | `SAMEORIGIN` | Stops other sites framing your pages |
| X-Content-Type-Options | `nosniff` | Stops browsers guessing file types |
| Referrer-Policy | `strict-origin-when-cross-origin` | Sends only your domain, not full URLs, to other sites |
| Permissions-Policy | `camera=(), microphone=(), geolocation=()` | Turns off browser features the site does not use |
| Cross-Origin-Opener-Policy | `same-origin` | Isolates your pages from windows other sites open |
| Content-Security-Policy | off, report-only when switched on | Limits where scripts, styles and images can load from |

## Features

* **One settings form** at Configuration > System > Header Guard, with a live preview of the exact headers the saved settings send.
* **Safe by default.** HSTS is only sent over HTTPS, subdomains and preload are opt-in, and a Content Security Policy starts in report-only mode.
* **Validation that prevents lock-outs.** HSTS preload is refused unless the max age is at least a year and subdomains are included, and malformed CSP directives are caught before they are saved.
* **Path exclusions** for pages that must be framed or embedded elsewhere, such as `/embed/*`.
* **Cache aware.** Responses carry the settings as a cache dependency, so saving the form updates cached pages straight away.
* **Drush commands** to list the headers this site sends and to audit any other site.

## Install

```bash
composer config repositories.header_guard vcs https://github.com/dwachira/header_guard
composer require dwachira/header_guard:dev-main
drush en header_guard
```

Or copy the folder into `web/modules/custom/header_guard` and enable it on the Extend page.

Grant the **Administer Header Guard** permission only to trusted roles. It is marked as restricted, because a careless policy can break the site for every visitor.

## Drush

```bash
# Headers this site sends on HTTPS pages
drush header-guard:list

# Same, for plain HTTP, which leaves out HSTS
drush header-guard:list --insecure

# Audit any site
drush header-guard:check https://example.org
```

`header-guard:check` reports each recommended header as present, report only or missing.

## Rolling out a Content Security Policy

1. Switch the policy on with **Report only** ticked.
2. Browse the site, especially the admin pages and any page with embedded maps, videos or analytics. Violations appear in the browser console.
3. Add the sources you trust to the policy until the console is quiet.
4. Untick **Report only** to enforce it.

## How it works

```text
src/
  HeaderBuilder.php                    settings in, headers out, no Drupal dependencies
  EventSubscriber/
    SecurityHeadersSubscriber.php      sets the headers on every main response
  Form/SettingsForm.php                admin form, validation and preview
  Drush/Commands/HeaderGuardCommands.php
```

The subscriber listens to `kernel.response` at priority -10, after core's `FinishResponseSubscriber`, so its values take precedence over core's own `X-Frame-Options` and `X-Content-Type-Options`. All header logic lives in `HeaderBuilder`, a plain PHP class, which keeps the rules fully unit testable.

## Tests

From the root of a Drupal site with the module in place and dev dependencies installed.

```bash
vendor/bin/phpunit -c web/core web/modules/custom/header_guard
```

* **Unit tests** cover every header rule, the HTTPS-only HSTS behaviour, CSP report-only switching, input sanitising, directive validation and the preload safety check.
* **Functional tests** install the module on a test site and check the real response headers, saving the settings form, validation messages, path exclusions and the permission on the settings page.

## Requirements

Drupal 10.3 or 11, PHP 8.1 or newer. Drush 12 or 13 for the commands.

## License

GPL-2.0-or-later, as for all Drupal code.
