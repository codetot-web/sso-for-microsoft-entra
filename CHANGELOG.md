# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 2.8.1 (2026-12-27)

### Security

- An existing WordPress account is no longer re-linked by email when it already belongs to a different Microsoft identity.
- Accounts that can manage the site or its users (`manage_options`, `edit_users`, `promote_users`, `create_users`, and super admins) are no longer linked to a Microsoft identity by email unless the new **Link Administrators by Email** setting is ticked. Accounts that are already linked keep working.
- Email linking is skipped when Entra's `xms_edov` claim reports that the email domain is not verified.

### Added

- **Link Administrators by Email** setting, the `sfme_allow_privileged_email_linking` filter and the `sfme_email_link_refused` action.

### Fixed

- The callback now logs and shows the real error code (for example `jwt_expired`, `state_invalid`, `pkce_verifier_missing`) instead of the generic `oidc_callback_failed`, so intermittent failures can be diagnosed from the error log (#32).
- Every error code the callback can return now has its own message in the error log and on the login page.
- `/sso/logout` without a valid nonce now leads to the WordPress logout confirmation screen instead of rendering an unrelated page.
- The Allow Local Login description no longer says the fallback is limited to administrators.

## 2.8.0 (2026-12-25)

### Added

- **Single Logout** setting — users who signed in with Microsoft are also signed out of Microsoft Entra when they log out of WordPress (#40).
- `sfme_login_redirect` filter to choose where users land after an SSO login (#38).
- `sfme_client_ip` filter so sites behind a trusted reverse proxy or CDN can supply the real visitor address for rate limiting and the error log (#36).
- `sfme_rate_limit_initiations` filter for the number of logins one client may start per window (#36).
- Developer documentation: `docs/architecture.md` and `docs/hooks.md`.
- `.distignore` so tests, development docs and tooling files are left out of the WordPress.org release (#41).

### Fixed

- **Force SSO** now works. The redirect was never hooked, so the setting had no effect. Logging out, password-protected posts, privacy confirmations and SSO error pages are not redirected (#35).
- Rate limiter no longer locks out legitimate users. Only failed callbacks count towards the limit, each once; starting a login is counted separately with a larger budget (#36).
- Error log entries older than 30 days are purged again. The cutoff was calculated from a date string and never matched, and raised a PHP warning on every log write (#37).
- `redirect_to` is kept through the Microsoft redirect, so users return to the page they were trying to open instead of always landing in wp-admin (#38).
- Errors returned by Microsoft to the callback (for example `access_denied` when the user cancels) are logged and shown as `idp_error_*` again. WordPress removes the `error` parameter from `$_GET` on rewritten URLs, so every such error was reported as missing callback parameters.
- SSO logins now fire the core `wp_login` action, so audit logs, session managers and other plugins see them (#39).
- Database upgrades run on any request, not only in wp-admin, so the error log table exists after a background update (#41).
- Removed `$wpdb->prepare()` calls without placeholders in the error logger (#37).

### Changed

- **Allow Local Login** is now enabled by default, so a site that has never saved the setting keeps the WordPress login form available under Force SSO. A value already saved in the settings is kept, except that sites with Force SSO ticked get Allow Local Login switched on once during the upgrade, because Force SSO takes effect for the first time in this version.
- Removed the unused `SFME_DB_VERSION` constant and the PHP 7 branch in the token validator; PHPCS compatibility target now matches the required PHP 8.0 (#41).
- README and setup guide no longer mention the removed default-role option and use the current `sfme_` filter names (#41).

## 2.7.1 (2026-08-04)

### Fixed

- Fatal error on environments without Composer. The incomplete `vendor/` directory was removed from the repo; the plugin has no runtime Composer dependencies and relies on its built-in autoloader.

## 2.7.0 (2026-07-29)

### Added

- Persistent SSO error log — all authentication failures are now stored in a dedicated database table (`sfme_error_log`) for admin review.
- Error Log section on the settings page — displays recent SSO errors with date, error code, message, IP address, and user agent. Includes a "Clear Log" button.
- User-facing error messages on the login page — SSO errors are now displayed as a styled notice above the login form instead of silently redirecting to the homepage with a query parameter.
- Database upgrade step v2 — creates the `sfme_error_log` table automatically on the next admin page load.

### Fixed

- `uninstall.php` now drops the `sfme_error_log` table on plugin deletion.

## 2.6.1 (2026-06-25)

### Fixed

- WordPress.org plugin directory assets (icon, banner) now served from the correct SVN directory path.

## 2.6.0 (2026-06-23)

### Added

- Structured database upgrade system: `SFME\Upgrader` class, `sfme_db_version` option, and versioned migration steps (#22)
- OAuth state is now bound to the initiating browser session via an `sfme_oauth_session` cookie, mitigating cross-site login attacks (#24)
- `sfme_allow_email_linking` filter to disable email-based account linking (#24)
- `sfme_user_linked_by_email` action fired when an existing user is linked by email fallback (#24)
- PHPUnit coverage for state/session binding and account linking controls

### Changed

- Minimum PHP requirement is now **8.0** (header, runtime check, admin notice, and `composer.json` aligned) (#23)
- `uninstall.php` now targets only the current `sfme_` namespace; legacy prefixes are migrated by the upgrader instead (#22)

### Fixed

- `uninstall.php` no longer leaves orphaned current-version data behind (#22)

## 2.5.3 (2026-05-14)

### Fixed

- Remove `.gitkeep` placeholder files that were incorrectly included in the release package (WordPress Plugin Check: `hidden_files` error).

## 2.5.2 (2026-05-05)

### Fixed

- ID token signature verification failed (`jwt_signature_invalid`) for Entra apps configured with per-application signing keys (optional claims or custom token signing policy). The JWKS URI now includes `?appid={client_id}` so the app-specific signing key is returned. Without this, `/discovery/v2.0/keys` omits the key Entra used to sign the id_token and validation fails even though the token is genuine.

## 2.5.1 (2026-04-28)

### Fixed

- `/sso/login` returning 404 after activation — rewrite rule is now registered in the activation hook before `flush_rewrite_rules()` so it is included in the persisted rules (#18)

## 2.5.0 (2026-04-28)

### Breaking

- Removed role mapping and default role selector — all new SSO users are assigned the Subscriber role
- Administrators promote users to other roles manually from the Users screen

### Removed

- `includes/user/class-role-mapper.php`
- `OPTION_ROLE_MAP` and `OPTION_DEFAULT_ROLE` constants
- Role Mapping settings section, `sanitize_role()`, `sanitize_role_map()`
- Role mapping JS (add/remove rows)

## 2.4.0 (2026-04-28)

### Added

- Settings link on the Plugins page next to Deactivate (#15)

## 2.3.0 (2026-04-28)

### Fixed

- Validate `$_SERVER['REQUEST_METHOD']` with `isset()` before accessing (Plugin Check compliance)
- Sanitize `redirect_to` parameter with `sanitize_url()` before passing to `wp_validate_redirect()`
- Prefix template variables (`$valid_styles`, `$style_class`, `$btn_css_class`) with `sfme_` to avoid global namespace collisions
- Suppress expected `slow_db_query` warning on Entra OID user lookup — runs once per login, required for identity resolution
- Reduce readme.txt tags from 6 to 5 (WordPress.org maximum)
- Add `phpcs:ignore` to uninstall.php direct DB queries (expected for cleanup)

## 2.2.0 (2026-04-28)

### Breaking

- **Removed SAML 2.0 support** — plugin now uses OpenID Connect with PKCE exclusively (#12)
- Removed `robrichards/xmlseclibs` and `litesaml/lightsaml` Composer dependencies
- Removed `/sso/saml-acs` endpoint, SAML Metadata Import section, and protocol selector from settings
- Removed `OPTION_AUTH_PROTOCOL` and `OPTION_SAML_METADATA` constants
- PHP 8.1 requirement remains (unchanged from 2.0.0)

### Fixed

- Client secret sanitization no longer trims whitespace before encrypting — preserves secrets that contain leading/trailing spaces
- Removed `load_plugin_textdomain()` call — unnecessary for WordPress.org hosted plugins since WordPress 4.6

### Changed

- External Services section in readme rewritten with detailed data flow description per WordPress.org review feedback
- Plugin description updated to reflect OIDC-only scope
- Admin help tabs updated: removed SAML Setup tab, rewrote Quick Start for OIDC
- Admin JS simplified: removed metadata import and protocol toggle functions

### Removed

- `includes/auth/class-saml-client.php`
- `includes/xml/class-metadata-parser.php`
- `includes/xml/class-xml-security.php`
- `tests/test-metadata-parser.php`
- `includes/xml/` directory

## 2.1.1 (2026-04-25)

### Added

- Admin notice warning when SAML protocol is active, recommending OIDC with PKCE (#10)
- Vietnamese translations for all new security strings
- SAML labeled as "Legacy", OIDC labeled as "Recommended" in protocol selector

### Changed

- Protocol description updated to explain SAML security risks (XSW, replay attacks)
- Updated .pot template and recompiled .mo binary for Vietnamese

## 2.1.0 (2026-04-25)

### Security

- **[Critical]** Fix SAML XML Signature Wrapping (XSW) — require assertion-level signature, reject response-only signatures that allow forged assertions to bypass authentication (#5)
- **[Critical]** Guard against privilege escalation via SSO default role — block `administrator` as default role in settings sanitization (#6)
- **[Medium]** Enforce SAML assertion conditions (NotBefore, NotOnOrAfter, AudienceRestriction) — prevents replay attacks with expired assertions (#7)
- **[Medium]** Add SSRF protection to SAML metadata import — host allowlist (Entra endpoints only) and private IP blocking (#8)

### Changed

- Default role for SSO auto-provisioning now defaults to `subscriber` (was `editor` in some deployments)
- Metadata import restricted to known Microsoft Entra hosts: `login.microsoftonline.com`, `login.windows.net`, `login.microsoftonline.us`, `login.chinacloudapi.cn`

## 2.0.3 (2026-04-17)

### Fixed

- JS lint errors in protocol toggle for CI compliance

## 2.0.2 (2026-04-17)

### Fixed

- Skip Client Secret requirement when SAML protocol is selected — no more false warning
- Hide Client Secret field in settings UI when SAML 2.0 is active
- Fix settings page URL slug and plugin name in admin notices

## 2.0.1 (2026-04-17)

### Fixed

- Update "Tested up to" to WordPress 6.9
- Include composer.json in distribution (required by Plugin Check)
- Full readme.txt rewrite with complete changelog and upgrade notices
- Add README.md for GitHub with badges, features, and issue reporting link

## 2.0.0 (2026-04-17)

### Breaking

- **Renamed plugin** from "Microsoft Entra SSO" to "SSO for Microsoft Entra" for WordPress.org and Microsoft trademark compliance
- **Renamed all internals** — namespace (`SFME`), constants (`SFME_*`), option keys (`sfme_*`), CSS/JS classes (`sfme-*`), AJAX actions, transients
- **Requires PHP 8.1+** (LightSaml dependency)

### Added

- Auto-migration of option keys from old prefix (`microsoft_entra_sso_*`) to new (`sfme_*`) on activation
- WordPress.org plugin assets (icon with shield design, banner)
- Contextual Help tabs on settings page (Quick Start, Azure Setup, SAML Setup, Troubleshooting)

### Fixed

- SAML signature verification rewritten using LightSaml — fixes digest validation failures with Azure responses
- NinjaFirewall compatibility documented (`.htninja` whitelist for SAML ACS endpoint)

### Changed

- GitHub repository: `microsoft-entra-sso` → `sso-for-microsoft-entra`
- SAML response parsing uses LightSaml for reliable binding, signature, and claims extraction

## 1.3.0 (2026-04-17)

### Added

- Contextual Help tabs on settings page — Quick Start, Azure Setup, SAML Setup, and Troubleshooting guides accessible via the Help button

### Fixed

- Replace manual XML signature verification with LightSaml library for reliable SAML response validation
- Load Composer vendor autoloader for third-party dependencies (LightSaml, xmlseclibs)
- NinjaFirewall compatibility: document `.htninja` whitelist requirement for SAML ACS endpoint

### Changed

- Require PHP 8.1+ (LightSaml dependency)
- SAML response parsing now uses LightSaml (same library as other WordPress SAML plugins)

## 1.2.0 (2026-04-17)

### Added

- Auto-extract Tenant ID and Client ID from federation metadata URL on import — eliminates manual entry of connection settings when using SAML metadata URL
- Auto-switch authentication protocol to SAML when importing federation metadata
- Rate Limiting settings section in admin — configurable max attempts and window duration from the settings page
- Debug logging for `sso_build_url_failed` error to aid troubleshooting

### Fixed

- Strip UTF-8 BOM from Microsoft federation metadata XML responses that caused XML parsing to fail silently
- Use Application (client) ID as SAML AuthnRequest Issuer instead of home URL — fixes AADSTS700016 "application not found" error
- Accept client_id as valid SAML AudienceRestriction value for Entra compatibility

### Changed

- Rate limiter now reads max attempts and window from database options instead of hardcoded defaults

## 1.1.0 (2026-04-17)

### Security

- **[Critical]** Fix SAML Signature Wrapping (XSW) — bind claims extraction to the verified assertion element instead of searching the entire document (#1)
- **[Critical]** Fix XPath injection in SAML reference lookup — validate ID with strict regex before interpolation (#1)
- **[High]** Remove dual-dispatch — SSO actions now only fire via `/sso/*` rewrite endpoints, old `wp-login.php?action=entra_*` routes disabled (#2)
- **[High]** Fix double rate-limit increment — remove redundant `Rate_Limiter::check()` from `OIDC_Client` that caused lockout after 2 logins (#2)
- **[High]** Add JWKS cache-refresh-on-failure — retry with fresh keys when signature verification fails (#3)
- **[High]** Use HKDF for encryption key derivation with plugin-specific context string (#3)
- **[High]** Route AJAX metadata import through `sanitize_saml_metadata()` callback (#3)
- **[Medium]** Require SAML `AudienceRestriction` — reject assertions that omit it (#4)
- **[Medium]** Read `redirect_to` from `$_GET` only, not `$_REQUEST` (#4)
- **[Medium]** Enforce HTTPS-only on OIDC discovery endpoint URLs (#4)
- **[Medium]** Fix `uninstall.php` meta key prefix from `_microsoft_entra_sso_` to `_messo_` (#4)

### Changed

- SSO callback endpoints moved from `wp-login.php` to custom `/sso/*` rewrite URLs:
  - `/sso/login` — initiate SSO
  - `/sso/callback` — OIDC authorization code callback
  - `/sso/saml-acs` — SAML Assertion Consumer Service
  - `/sso/logout` — single log-out
- **Breaking:** Azure App Registration redirect URI must be updated to `https://yoursite.com/sso/callback`
- **Breaking:** Existing encrypted client secrets must be re-entered (HKDF key derivation change)

## 1.0.0 (2026-03-31)

- Initial release
- OpenID Connect authentication with PKCE
- SAML 2.0 support with federation metadata XML import
- Admin settings page with encrypted secret storage
- User provisioning and role mapping from Entra groups
- Rate limiting on login attempts
- WordPress.org Plugin Check (PCP) compliant
