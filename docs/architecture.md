# Architecture

How SSO for Microsoft Entra is put together. For installation and settings, see the [setup guide](setup-guide.md). For filters and actions, see [hooks](hooks.md).

## Overview

The plugin signs users in to WordPress with Microsoft Entra ID using the OpenID Connect Authorization Code flow with PKCE. It has no runtime Composer dependencies: JWT validation, PKCE and encryption are implemented in the plugin with PHP's OpenSSL and libsodium extensions.

- **Requires:** PHP 8.0, WordPress 6.0, a single-tenant Entra app registration.
- **Namespace:** `SFME`, autoloaded from `includes/` by `includes/class-autoloader.php` (`SFME\Auth\OIDC_Client` → `includes/auth/class-oidc-client.php`).
- **Prefix:** `sfme_` for options, transients, hooks and the database table; `_sfme_` for user meta.

## Components

| Class | File | Responsibility |
|---|---|---|
| `Plugin` | `includes/class-plugin.php` | Singleton. Registers hooks, the `/sso/*` rewrite rule and the option name constants. |
| `Upgrader` | `includes/class-upgrader.php` | Versioned database upgrades. |
| `Login\Login_Handler` | `includes/login/class-login-handler.php` | Handles `/sso/login`, `/sso/callback`, `/sso/logout`, Force SSO, and creating the WordPress session. |
| `Login\Login_Button` | `includes/login/class-login-button.php` | "Sign in with Microsoft" button and SSO error notice on `wp-login.php`. |
| `Auth\OIDC_Client` | `includes/auth/class-oidc-client.php` | Discovery document, authorization URL, token exchange, callback validation. |
| `Auth\Token_Validator` | `includes/auth/class-token-validator.php` | ID token signature (RS256 against the JWKS) and claim validation. |
| `Auth\PKCE` | `includes/auth/class-pkce.php` | Code verifier and S256 challenge. |
| `Security\State_Manager` | `includes/security/class-state-manager.php` | One-time state, nonce, PKCE verifier and post-login redirect, stored as transients. |
| `Security\Rate_Limiter` | `includes/security/class-rate-limiter.php` | Per-IP attempt counters and client IP resolution. |
| `Security\Encryption` | `includes/security/class-encryption.php` | Encrypts the client secret at rest. |
| `User\User_Handler` | `includes/user/class-user-handler.php` | Finds, links or creates the WordPress user for a set of claims. |
| `User\User_Meta` | `includes/user/class-user-meta.php` | User meta keys and lookup by Entra object ID. |
| `Logging\Error_Logger` | `includes/logging/class-error-logger.php` | Persistent SSO error log table. |
| `Admin\Settings_Page`, `Admin\Settings_Fields`, `Admin\Admin_Notices` | `includes/admin/` | Settings screen (Settings → Entra SSO), field definitions, admin notices. |

## Endpoints

`Plugin::on_init()` registers the rewrite rule `^sso/([a-z-]+)/?$`. `Plugin::handle_sso_request()` runs on `template_redirect` and maps the slug to a `Login_Handler` action. Nothing is dispatched from `wp-login.php`.

| URL | Handler | Purpose |
|---|---|---|
| `/sso/login` | `Login_Handler::handle_login()` | Starts a login and redirects to Microsoft. Accepts `redirect_to`. |
| `/sso/callback` | `Login_Handler::handle_callback()` | Redirect URI registered in Entra. Receives `code` and `state`. |
| `/sso/logout` | `Login_Handler::handle_logout()` | Ends the WordPress session, then redirects to the Entra logout endpoint. Requires a `log-out` nonce. |

The rewrite rule is flushed on activation and deactivation.

## Login flow

1. The user opens `/sso/login`, from the button on `wp-login.php` or through Force SSO.
2. `handle_login()` checks the rate limits and calls `OIDC_Client::get_authorization_url()`.
3. `get_authorization_url()` loads the discovery document, creates a state, a nonce and a PKCE verifier, stores them (and the validated `redirect_to`) through `State_Manager`, and returns the Microsoft authorization URL.
4. Microsoft authenticates the user and redirects to `/sso/callback?code=…&state=…`.
5. `handle_callback()` accepts GET only, rejects IdP errors and missing parameters, checks the rate limit, and calls `OIDC_Client::handle_callback()`.
6. `OIDC_Client::handle_callback()` validates and consumes the state, reads the PKCE verifier, exchanges the code at the token endpoint with the client secret and verifier, consumes the nonce, and has `Token_Validator` verify the ID token.
7. `User_Handler::find_or_create()` resolves the WordPress user.
8. `Login_Handler::authenticate_user()` sets the auth cookie, fires `wp_login` and `sfme_user_authenticated`, and redirects to the stored destination or wp-admin.

Any failure is written to the error log and the browser is sent to `wp-login.php?sso_error=<code>`, where `Login_Button::display_error()` shows a message.

## Security model

- **State.** 128-bit random value. The transient stores a SHA-256 hash of a session token held in the `sfme_oauth_session` cookie (HttpOnly, SameSite=Lax), so a state is only accepted from the browser that started the login. Single use, 10-minute lifetime.
- **Nonce.** 128-bit random value sent in the authorization request and required in the ID token. Single use.
- **PKCE.** S256 challenge. The verifier is stored against a hash of the state and consumed in the callback.
- **ID token.** Only `RS256` is accepted. The signature is verified against the tenant's JWKS (with `appid` appended for per-application signing keys) before any claim is trusted. `iss`, `aud`, `exp`, `nbf`, `iat` and `nonce` are checked with 60 seconds of clock skew. A failed signature check clears the JWKS cache and retries once to handle key rotation.
- **Issuer.** Must equal the issuer in the tenant's discovery document, so tokens from other tenants are rejected. Multi-tenant values such as `common` do not work.
- **Client secret.** Encrypted with libsodium secretbox, or AES-256-GCM when libsodium is unavailable. The key is derived with HKDF from the `AUTH` salt in `wp-config.php`; changing the salts makes the stored secret unreadable and it must be entered again.
- **Rate limiting.** Failed callbacks are counted per client IP (default 5 per 15 minutes). Starting a login is counted separately with a larger budget. The address comes from `REMOTE_ADDR` unless the `sfme_client_ip` filter supplies another.
- **Redirects.** `redirect_to` is validated with `wp_validate_redirect()` when stored and again before use.
- **HTTPS.** Discovery endpoints are stored only if they use `https`.

## User resolution

`User_Handler::find_or_create()` works in this order:

1. Look up the Entra object ID (`oid`) in user meta.
2. Otherwise match an existing WordPress user by email, using the `email` claim or a `preferred_username` that is an email address. Controlled by the `sfme_allow_email_linking` filter. The match is refused when the account is already linked to another object ID (`sfme_link_conflict`), or when it can manage the site or its users and **Link Administrators by Email** is off (`sfme_link_privileged`).
3. Otherwise create a user with the Subscriber role, if Auto-Create Users is on.
4. Otherwise fail with `sfme_user_not_found`.

On every login the name fields, last login time, object ID and groups claim are refreshed. Roles are never changed by the plugin.

## Stored data

### Options

| Option | Content |
|---|---|
| `sfme_tenant_id`, `sfme_client_id` | Entra directory and application IDs. |
| `sfme_client_secret` | Encrypted client secret. |
| `sfme_auto_redirect` | Force SSO. |
| `sfme_allow_local_login` | Allow Local Login. Treated as on when never saved. |
| `sfme_single_logout` | Single Logout. |
| `sfme_user_provisioning` | Auto-Create Users. |
| `sfme_button_text`, `sfme_button_style` | Login button appearance. |
| `sfme_rate_limit_max`, `sfme_rate_limit_window` | Failed attempts allowed and window length in seconds. |
| `sfme_db_version` | Last upgrade step applied. |

### Transients

| Key | Lifetime | Content |
|---|---|---|
| `sfme_state_{state}` | 10 min | Hash of the browser session token. |
| `sfme_nonce_{nonce}` | 10 min | Marker for an issued nonce. |
| `sfme_pkce_{sha256(state)}` | 10 min | PKCE verifier. |
| `sfme_redirect_{sha256(state)}` | 10 min | Post-login destination. |
| `sfme_rate_{md5(identifier)}` | Rest of the window | Attempt count and window start. |
| `sfme_discovery_{md5(tenant)}` | 24 h | Authorization, token and JWKS endpoints and issuer. |
| `sfme_jwks_{md5(uri)}` | 24 h | Signing keys. |

### User meta

`_sfme_entra_oid`, `_sfme_last_login`, `_sfme_entra_groups`, `_sfme_login_method`.

### Table

`{prefix}sfme_error_log`: `id`, `error_code`, `error_message`, `ip_address`, `user_agent`, `context`, `created_at`. Entries older than 30 days are removed on each write, and the table is capped at 1000 rows.

`uninstall.php` deletes the options, transients, user meta and the table.

## Database upgrades

`Upgrader::maybe_upgrade()` runs on `init` and on activation. It compares `sfme_db_version` with `Upgrader::DB_VERSION`, runs each missing step in order, then stores the new version once all steps have run.

| Step | Change |
|---|---|
| 1 | Renames legacy `microsoft_entra_sso_*` options to `sfme_*`. |
| 2 | Creates the error log table. |
| 3 | Turns Allow Local Login on for sites that have Force SSO on. |

To add a step, write `upgrade_vN()`, add it to the list in `do_upgrade()` and raise `DB_VERSION`.

## External services

All requests go to `https://login.microsoftonline.com/{tenant}`: the discovery document, the JWKS, the token endpoint (server to server) and the authorization and logout endpoints (browser redirects). Nothing is sent anywhere else.

## Development

```bash
composer install
vendor/bin/phpcs --standard=phpcs.xml.dist
vendor/bin/phpunit
```

- Coding standard: WordPress-Extra and WordPress-Docs, PHP compatibility 8.0+.
- Tests are plain PHPUnit with WordPress stubs in `tests/bootstrap.php`; no WordPress install is needed. `OIDC_Client` and the redirecting parts of `Login_Handler` are not covered.
- CI (`.github/workflows/ci.yml`) runs PHPCS and PHPUnit on PHP 8.0 to 8.4.

## Release

1. Update the version in the plugin header, `SFME_VERSION` and `Stable tag` in `readme.txt`.
2. Move the Unreleased entries in `CHANGELOG.md` under the new version and add the matching entry to `readme.txt`.
3. Merge to `main` and publish a GitHub release tagged `vX.Y.Z`.
4. `.github/workflows/deploy.yml` deploys the tag to WordPress.org. Files listed in `.distignore` are left out.
