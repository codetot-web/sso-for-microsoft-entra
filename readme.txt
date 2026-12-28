=== SSO for Microsoft Entra ===
Contributors: khoipro, codetot
Tags: sso, microsoft, entra, azure, single-sign-on
Requires at least: 6.0
Tested up to: 7.2
Requires PHP: 8.0
Stable tag: 2.8.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Single Sign-On authentication for WordPress using Microsoft Entra ID (Azure AD) via OpenID Connect with PKCE.

== Description ==

**SSO for Microsoft Entra** enables your WordPress site to authenticate users through Microsoft Entra ID (formerly Azure Active Directory). Users can sign in with their existing Microsoft 365 / work accounts — no separate WordPress password required.

**Key features:**

* **OpenID Connect (OIDC)** with PKCE — the most secure OAuth 2.0 flow, no client secret exposure.
* Automatic user provisioning — create WordPress accounts on first SSO login.
* Encrypted client-secret storage using WordPress secret keys.
* Configurable rate limiting on SSO login attempts.
* Optional auto-redirect from the WordPress login page directly to Entra.
* Contextual Help tabs with setup guides built into the settings page.
* Vietnamese translation included. Community translations via translate.wordpress.org.
* No jQuery dependency.

== Installation ==

1. Upload the `sso-for-microsoft-entra` folder to `/wp-content/plugins/` or install via the WordPress plugin installer.
2. Activate the plugin from the **Plugins** screen.
3. In Azure Portal, go to **App registrations → + New registration**.
4. Set **Redirect URI** (Web) to `https://yoursite.com/sso/callback`.
5. Copy the **Application (client) ID** and **Directory (tenant) ID** from the overview page.
6. Go to **Certificates & secrets → + New client secret** → copy the Value.
7. In WordPress, go to **Settings → Entra SSO**, enter **Tenant ID**, **Client ID**, and **Client Secret**. Click **Save Changes**.
8. Go to **API permissions → + Add permission → Microsoft Graph → Delegated: openid, profile, email**.
9. Test in an incognito window — click "Sign in with Microsoft" on the login page.

For detailed instructions, click the **Help** button on the settings page, or see the [setup guide on GitHub](https://github.com/codetot-web/sso-for-microsoft-entra).

== External Services ==

This plugin communicates with Microsoft Entra ID (Azure AD) endpoints to perform OpenID Connect authentication.

**What data is sent and when:**

* When a user clicks "Sign in with Microsoft", their browser is redirected to the Microsoft authorization endpoint. No user data is sent by the plugin at this stage — Microsoft handles the login form.
* After the user authenticates, the plugin exchanges an authorization code for tokens by sending the code, client ID, client secret, and PKCE verifier to the Microsoft token endpoint. This happens server-to-server.
* The plugin fetches the OIDC discovery document and JSON Web Key Set (JWKS) to validate token signatures. These are public endpoints and no user data is sent.

**Endpoints contacted:**

* Authorization: `https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize`
* Token exchange: `https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token`
* OIDC discovery: `https://login.microsoftonline.com/{tenant}/v2.0/.well-known/openid-configuration`
* JWKS (token signing keys): URL from discovery document, typically `https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys`
* Logout: `https://login.microsoftonline.com/{tenant}/oauth2/v2.0/logout`

All endpoints are owned and operated by Microsoft Corporation. The `{tenant}` value is the Directory (tenant) ID configured by the site administrator.

* [Microsoft Privacy Statement](https://privacy.microsoft.com/en-us/privacystatement)
* [Microsoft Terms of Service](https://www.microsoft.com/en-us/servicesagreement)

No data is sent to any other third-party services. Authentication tokens are validated locally using public signing keys and are never stored beyond the active session.

== Frequently Asked Questions ==

= Does this plugin work with personal Microsoft accounts (outlook.com)? =

No. It is designed for organisational accounts managed through a Microsoft Entra ID tenant.

= What happens when a user logs in for the first time? =

If **Auto-Create Users** is enabled, the plugin creates a WordPress account using the email and display name from the Entra token with the **Subscriber** role. Administrators can promote users to other roles manually.

= Is the client secret stored securely? =

Yes. Encrypted using libsodium (XSalsa20-Poly1305) or AES-256-GCM with a key derived from WordPress secret keys. Never written to log files.

== Support ==

* **Bug reports and feature requests:** [GitHub Issues](https://github.com/codetot-web/sso-for-microsoft-entra/issues)
* **Documentation:** Click the Help button on the plugin settings page, or see the [GitHub README](https://github.com/codetot-web/sso-for-microsoft-entra).
* **Security vulnerabilities:** Please report privately via [GitHub Security Advisories](https://github.com/codetot-web/sso-for-microsoft-entra/security/advisories).

== Screenshots ==

1. **Settings page** — Connection, authentication, and user provisioning settings.
2. **Login page** — Microsoft sign-in button on the WordPress login form.

== Changelog ==

= 2.8.1 =
* **Security:** An existing WordPress account is no longer re-linked by email when it already belongs to a different Microsoft identity.
* **Security:** Accounts that can manage the site or its users are no longer linked to a Microsoft identity by email unless the new "Link Administrators by Email" setting is ticked. Accounts that are already linked keep working.
* **Security:** Email linking is skipped when Microsoft Entra reports that the email domain is not verified.
* **Added:** "Link Administrators by Email" setting, the `sfme_allow_privileged_email_linking` filter and the `sfme_email_link_refused` action.
* **Fixed:** The error log and the login page show the real error code (for example `jwt_expired`, `state_invalid`) instead of a generic callback failure, and every code has its own message.
* **Fixed:** `/sso/logout` without a valid nonce leads to the WordPress logout confirmation screen.
* **Fixed:** The Allow Local Login description no longer says the fallback is limited to administrators.

= 2.8.0 =
* **Fixed:** Force SSO now works. The redirect was never hooked, so the setting had no effect. Logging out, password-protected posts and SSO error pages are not redirected.
* **Fixed:** Rate limiter no longer locks out legitimate users. Only failed callbacks count towards the limit; starting a login is counted separately with a larger budget.
* **Fixed:** Errors returned by Microsoft (for example when the user cancels) are logged and shown with their real code instead of "missing callback parameters".
* **Fixed:** Users return to the page they were trying to open after signing in, instead of always landing in wp-admin.
* **Fixed:** SSO logins now fire the core `wp_login` action, so audit logs and session managers see them.
* **Fixed:** Error log entries older than 30 days are purged again, and the PHP warning raised on each log write is gone.
* **Fixed:** Database upgrades run on any request, so the error log table exists after a background update.
* **Added:** Single Logout setting — also sign users out of Microsoft Entra when they log out of WordPress.
* **Added:** Filters `sfme_login_redirect`, `sfme_client_ip` (for sites behind a reverse proxy or CDN) and `sfme_rate_limit_initiations`.
* **Changed:** Allow Local Login is enabled by default. Sites with Force SSO ticked get it switched on once during the upgrade.

= 2.7.1 =
* **Fixed:** Fatal error on environments without Composer. The incomplete `vendor/` directory (only autoloader files, missing package files) was removed from the repo. The plugin has no runtime Composer dependencies and now relies on its built-in PSR-4 autoloader, so it works without `composer install`.

= 2.7.0 =
* **Added:** Persistent SSO error log — all authentication failures are now stored in a dedicated database table for admin review.
* **Added:** Error Log section on the settings page — displays recent SSO errors with date, error code, message, IP address, and user agent. Includes a "Clear Log" button.
* **Added:** User-facing error messages on the login page — SSO errors are now displayed as a styled notice above the login form instead of silently redirecting to the homepage with a query parameter.
* **Added:** Database upgrade step v2 — creates the `sfme_error_log` table automatically on the next admin page load.
* **Fixed:** `uninstall.php` now drops the `sfme_error_log` table on plugin deletion.

= 2.6.1 =
* **Fixed:** WordPress.org plugin directory assets (icon, banner) served from the correct SVN path.

= 2.6.0 =
* **Added:** Database upgrade system with `sfme_db_version` and automatic migration of legacy option prefixes.
* **Added:** OAuth state is now bound to the initiating browser session via a short-lived `sfme_oauth_session` cookie.
* **Added:** `sfme_allow_email_linking` filter and `sfme_user_linked_by_email` action for controlling email-based account linking.
* **Changed:** Minimum PHP requirement is now **8.0**.
* **Fixed:** `uninstall.php` now fully removes all current-version plugin data.

= 2.5.3 =
* **Fixed:** Remove `.gitkeep` placeholder files that were incorrectly included in the release package (WordPress Plugin Check: hidden_files).

= 2.5.2 =
* **Fixed:** ID token signature verification failed (`jwt_signature_invalid`) for Entra apps that use per-application signing keys. The plugin now appends `?appid={client_id}` when fetching the JWKS so the app-specific signing key is included.

= 2.5.1 =
* **Fixed:** `/sso/login` returning 404 after activation — rewrite rule is now registered before flush.

= 2.5.0 =
* **Breaking:** Removed role mapping and default role selector. All new SSO users are assigned the Subscriber role. Administrators promote users manually.
* **Removed:** Role Mapping settings section and Role_Mapper class.

= 2.4.0 =
* **Added:** Settings link on the Plugins page next to Deactivate.

= 2.3.0 =
* **Fixed:** Validate `$_SERVER['REQUEST_METHOD']` before accessing it (Plugin Check compliance).
* **Fixed:** Sanitize `redirect_to` parameter with `sanitize_url()`.
* **Fixed:** Prefix template variables with `sfme_` to avoid global namespace collisions.
* **Fixed:** Suppress expected slow DB query warning on Entra OID user lookup.
* **Fixed:** Reduce tags to 5 maximum per WordPress.org guidelines.

= 2.2.0 =
* **Breaking:** Removed SAML 2.0 support. The plugin now uses OpenID Connect with PKCE exclusively.
* **Breaking:** Removed `robrichards/xmlseclibs` and `litesaml/lightsaml` dependencies — no Composer vendor packages required.
* **Breaking:** Removed SAML Metadata Import section, protocol selector, and `/sso/saml-acs` endpoint.
* **Fixed:** Client secret sanitization no longer trims whitespace before encrypting (preserves secrets with leading/trailing spaces).
* **Fixed:** Removed `load_plugin_textdomain()` call — unnecessary for WordPress.org hosted plugins since WordPress 4.6.
* **Improved:** External Services section in readme rewritten with detailed data flow description.

= 2.0.3 =
* **Fixed:** JS lint errors in protocol toggle (CI green).

= 2.0.2 =
* **Fixed:** Skip Client Secret requirement when SAML protocol is selected.
* **Fixed:** Hide Client Secret field in settings when SAML 2.0 is active.
* **Fixed:** Settings URL slug and plugin name in admin notices.

= 2.0.1 =
* **Fixed:** Update "Tested up to" to WordPress 6.9.
* **Fixed:** Include composer.json in distribution (Plugin Check compliance).
* **Added:** README.md for GitHub with badges, support links.
* **Added:** Support section in readme.txt with GitHub Issues link.

= 2.0.0 =
* **Breaking:** Renamed plugin from "Microsoft Entra SSO" to "SSO for Microsoft Entra" for trademark compliance.
* **Breaking:** All internal names changed — namespace (`SFME`), option keys (`sfme_*`), CSS/JS classes (`sfme-*`). Existing settings auto-migrate on activation.
* **Breaking:** Requires PHP 8.1+ (LightSaml dependency).
* **Added:** Auto-extract Tenant ID and Client ID from federation metadata URL.
* **Added:** Auto-switch to SAML protocol when importing metadata.
* **Added:** Configurable rate limiting settings in admin (Max Attempts, Window).
* **Added:** Contextual Help tabs on settings page (Quick Start, Azure Setup, SAML Setup, Troubleshooting).
* **Added:** WordPress.org plugin assets (icon, banner).
* **Added:** Vietnamese translation.
* **Fixed:** SAML signature verification — replaced manual XML canonicalization with LightSaml library.
* **Fixed:** UTF-8 BOM in Microsoft federation metadata causing XML parse failure.
* **Fixed:** SAML Issuer using home URL instead of client ID (AADSTS700016).
* **Fixed:** Metadata wiped on settings save — now preserves AJAX-imported values.

= 1.2.0 =
* Auto-extract Tenant ID and Client ID from federation metadata URL on import.
* Auto-switch to SAML protocol when importing metadata.
* Rate limiting settings in admin UI.
* Strip UTF-8 BOM from Microsoft metadata XML.
* Use client ID as SAML AuthnRequest Issuer.
* Preserve SAML metadata on settings form save.

= 1.1.0 =
* **Security:** Fix critical SAML Signature Wrapping (XSW) and XPath injection.
* **Security:** Fix double rate-limiting lockout after 2 logins.
* **Security:** Add JWKS cache-refresh-on-failure.
* **Security:** Use HKDF for encryption key derivation.
* **Changed:** SSO endpoints moved from `wp-login.php` to `/sso/*` custom URLs.

= 1.0.0 =
* Initial release.
* OpenID Connect with PKCE, SAML 2.0, user provisioning, role mapping, rate limiting.

== Upgrade Notices ==

= 2.8.1 =
Security release. Administrators who have never signed in with Microsoft are no longer linked by email automatically: tick "Link Administrators by Email" under User Provisioning, let them sign in once, then untick it. Accounts already linked are not affected, and wp-login.php?local=1 keeps working.

= 2.8.0 =
Force SSO takes effect for the first time. If it is ticked, wp-login.php will redirect to Microsoft after updating. Allow Local Login is switched on once for those sites; the local form stays available at wp-login.php?local=1.

= 2.6.0 =
No manual action required. Legacy `microsoft_entra_sso_*` options are migrated automatically to `sfme_*` on the next admin page load.

= 2.2.0 =
SAML 2.0 support has been removed. If you were using SAML, switch to OpenID Connect: create an Azure App Registration, set the redirect URI to `https://yoursite.com/sso/callback`, and enter your Tenant ID, Client ID, and Client Secret.

= 2.0.2 =
Client Secret field is now hidden for SAML setups and no longer triggers a missing-field warning.

= 2.0.1 =
Fix WordPress 6.9 compatibility header and Plugin Check compliance.

= 2.0.0 =
**Breaking:** Plugin renamed and all internal prefixes changed. Settings auto-migrate on activation — just deactivate and reactivate. Requires PHP 8.1+.

= 1.1.0 =
**Breaking:** Update Azure redirect URI to `https://yoursite.com/sso/callback`. Re-enter client secret (encryption changed). Flush permalinks.

= 1.0.0 =
Initial release.
