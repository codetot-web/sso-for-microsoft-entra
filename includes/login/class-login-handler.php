<?php
/**
 * Login flow handler — handles the /sso/{login,callback,logout} endpoints.
 *
 * Plugin::handle_sso_request() maps each endpoint to an internal action name
 * and calls dispatch():
 *  - entra_login      : redirect the browser to the IdP authorization endpoint.
 *  - entra_callback   : process the OIDC authorization code response.
 *  - entra_logout     : single log-out redirect.
 *
 * Security notes throughout this file explain every decision that affects the
 * authentication security boundary.
 *
 * @package SFME\Login
 */

namespace SFME\Login;

defined( 'ABSPATH' ) || exit;

use SFME\Plugin;
use SFME\Auth\OIDC_Client;
use SFME\Logging\Error_Logger;
use SFME\Security\Rate_Limiter;
use SFME\Security\State_Manager;
use SFME\User\User_Handler;
use SFME\User\User_Meta;

/**
 * Class Login_Handler
 *
 * All methods are static so this class acts as a namespace for hooks rather
 * than a stateful object. Hooks are registered via init().
 */
class Login_Handler {

	// -------------------------------------------------------------------------
	// Initialisation
	// -------------------------------------------------------------------------

	/**
	 * Actions on wp-login.php that Force SSO must never redirect.
	 *
	 * Logging out, unlocking a password-protected post and confirming a
	 * privacy request all go through wp-login.php without being a login.
	 *
	 * @var string[]
	 */
	const FORCE_SSO_EXEMPT_ACTIONS = array( 'logout', 'postpass', 'confirmaction' );

	// -------------------------------------------------------------------------
	// Dispatcher
	// -------------------------------------------------------------------------

	/**
	 * Route the request to the appropriate handler based on the 'action' param.
	 *
	 * WordPress itself uses the 'action' query parameter on wp-login.php to
	 * distinguish login, logout, register, etc. We follow the same convention
	 * with Entra-specific action names to avoid collisions.
	 *
	 * @return void
	 */
	public static function dispatch(): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$action = isset( $_GET['action'] ) ? sanitize_key( $_GET['action'] ) : '';

		switch ( $action ) {
			case 'entra_login':
				self::handle_login();
				break;

			case 'entra_callback':
				self::handle_callback();
				break;

			case 'entra_logout':
				self::handle_logout();
				break;
		}
	}

	// -------------------------------------------------------------------------
	// Action: entra_login
	// -------------------------------------------------------------------------

	/**
	 * Redirect the user to the IdP authorization endpoint.
	 *
	 * Reads the configured auth protocol and delegates URL construction to
	 * the appropriate client class. Rate-limiting is applied here to prevent
	 * an attacker from hammering the endpoint to exhaust Entra quota.
	 *
	 * @return void
	 */
	public static function handle_login(): void {
		$plugin = Plugin::get_instance();

		// Bail if SSO is not configured.
		if ( ! self::is_sso_configured() ) {
			wp_die(
				esc_html__( 'SSO is not configured. Please contact your administrator.', 'sso-for-microsoft-entra' ),
				esc_html__( 'SSO Not Configured', 'sso-for-microsoft-entra' ),
				array( 'response' => 503 )
			);
		}

		// Security: rate-limit by IP to reduce IdP redirect abuse.
		//
		// Starting a login is not a failure, so it is counted in its own bucket
		// with a much larger budget. The failure bucket is still checked so a
		// locked-out client is stopped before being sent to Microsoft.
		$ip       = self::get_client_ip();
		$init_key = 'init|' . $ip;

		if ( ! Rate_Limiter::check( $ip ) || ! Rate_Limiter::check( $init_key, Rate_Limiter::get_max_initiations() ) ) {
			Error_Logger::log(
				'login_rate_limited',
				Error_Logger::get_error_label( 'login_rate_limited' ),
				'login_handler'
			);

			wp_die(
				esc_html__( 'Too many login attempts. Please try again later.', 'sso-for-microsoft-entra' ),
				esc_html__( 'Rate Limited', 'sso-for-microsoft-entra' ),
				array( 'response' => 429 )
			);
		}
		Rate_Limiter::record( $init_key );

		$auth_url = OIDC_Client::get_authorization_url( self::get_requested_redirect() );

		if ( is_wp_error( $auth_url ) ) {
			if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
				// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Intentional debug logging
				error_log( 'SFME build URL error: ' . $auth_url->get_error_code() . ' — ' . $auth_url->get_error_message() );
			}
			self::redirect_with_error( 'sso_build_url_failed' );
			return;
		}

		// Security: wp_redirect() calls wp_sanitize_redirect() internally and
		// wp_safe_redirect() would block the external Entra domain. We use
		// wp_redirect() intentionally here because the destination is an
		// external HTTPS URL constructed entirely by our own code.
		wp_redirect( $auth_url ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect
		exit;
	}

	// -------------------------------------------------------------------------
	// Action: entra_callback (OIDC)
	// -------------------------------------------------------------------------

	/**
	 * Process the OIDC authorization code callback from Entra.
	 *
	 * Flow:
	 *  1. Verify required parameters are present.
	 *  2. Check for error response from IdP.
	 *  3. Delegate to OIDC_Client::handle_callback() to exchange code for tokens.
	 *  4. Find or create the WordPress user via User_Handler.
	 *  5. Log the user in and redirect.
	 *
	 * @return void
	 */
	public static function handle_callback(): void {
		// Security: verify this is a GET request; OIDC redirects are always GET.
		if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || 'GET' !== $_SERVER['REQUEST_METHOD'] ) {
			self::redirect_with_error( 'invalid_request_method' );
			return;
		}

		// Surface IdP errors immediately with a safe error code.
		$idp_error = self::get_idp_error();
		if ( '' !== $idp_error ) {
			self::redirect_with_error( 'idp_error_' . $idp_error );
			return;
		}

		// Security: code and state must both be present; absence indicates a
		// tampered or incomplete redirect.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( empty( $_GET['code'] ) || empty( $_GET['state'] ) ) {
			self::redirect_with_error( 'missing_callback_params' );
			return;
		}

		// Rate-limit by IP to prevent code-hammering.
		// Only the check happens here. OIDC_Client::handle_callback() records
		// each failed callback once, so a successful login costs nothing.
		$ip = self::get_client_ip();
		if ( ! Rate_Limiter::check( $ip ) ) {
			self::redirect_with_error( 'rate_limited' );
			return;
		}

		// Delegate token exchange and claims extraction to OIDC_Client.
		// Pass the entire $_GET array so it can access code, state, and any
		// additional parameters (e.g. session_state) without coupling.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$claims = OIDC_Client::handle_callback( $_GET );

		if ( is_wp_error( $claims ) ) {
			// Log the internal error without exposing details to the browser.
			if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
				// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Intentional debug logging when WP_DEBUG is enabled
				error_log( 'SFME OIDC callback error: ' . $claims->get_error_code() . ' — ' . $claims->get_error_message() );
			}

			// Surface the real error code so the admin error log shows the actual
			// root cause (e.g. jwt_expired, state_invalid) instead of the generic
			// 'oidc_callback_failed' catch-all. Error_Logger::get_error_label()
			// already maps these codes to specific human-readable messages.
			$error_code = $claims->get_error_code();
			if ( '' === $error_code ) {
				$error_code = 'oidc_callback_failed';
			}

			self::redirect_with_error( $error_code );
			return;
		}

		// The destination requested before the redirect to Microsoft was stored
		// against the state token; Microsoft does not echo it back.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- The OAuth state was validated by OIDC_Client::handle_callback().
		$state = sanitize_text_field( wp_unslash( $_GET['state'] ) );

		self::authenticate_user( $claims, 'oidc', State_Manager::get_redirect( $state ) );
	}

	// -------------------------------------------------------------------------
	// Action: entra_logout
	// -------------------------------------------------------------------------

	/**
	 * Handle log-out from both WordPress and Entra.
	 *
	 * Signs the user out of WordPress first, then redirects to the Entra
	 * logout endpoint to clear the Entra session. Without this, a user who
	 * clicks "Logout" in WordPress would still have an active Entra session
	 * and could silently re-authenticate.
	 *
	 * @return void
	 */
	public static function handle_logout(): void {
		// Security: require a valid WP nonce to prevent CSRF-triggered logouts
		// from malicious pages embedding a hidden image or iframe.
		$nonce = isset( $_REQUEST['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['_wpnonce'] ) ) : '';

		if ( ! wp_verify_nonce( $nonce, 'log-out' ) ) {
			// Send the visitor to the core logout confirmation screen. The URL
			// is built without wp_logout_url() on purpose: that would attach a
			// fresh nonce and turn this request into a one-click logout.
			wp_safe_redirect( site_url( 'wp-login.php?action=logout', 'login' ) );
			exit;
		}

		// Sign the user out of WordPress.
		wp_logout();

		$plugin = Plugin::get_instance();
		$tenant = (string) $plugin->get_option( Plugin::OPTION_TENANT_ID, '' );

		// Only redirect to Entra logout when tenant is configured.
		if ( '' !== $tenant ) {
			$logout_url = 'https://login.microsoftonline.com/' . rawurlencode( $tenant ) . '/oauth2/v2.0/logout';

			$post_logout_redirect = add_query_arg(
				'loggedout',
				'true',
				home_url()
			);

			$logout_url = add_query_arg(
				'post_logout_redirect_uri',
				rawurlencode( $post_logout_redirect ),
				$logout_url
			);

			wp_redirect( $logout_url ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect
			exit;
		}

		// No Entra logout configured — redirect to home page.
		wp_safe_redirect( add_query_arg( 'loggedout', 'true', home_url() ) );
		exit;
	}

	// -------------------------------------------------------------------------
	// Force SSO
	// -------------------------------------------------------------------------

	/**
	 * Automatically redirect unauthenticated visitors to the SSO login flow.
	 *
	 * Called from Plugin::on_login_init() on the login_init hook, before any
	 * HTML output. The redirect is skipped when:
	 *  - The user is already authenticated.
	 *  - The request is not a login (logout, post password, privacy confirmation).
	 *  - wp-login.php is showing an SSO error or the "logged out" notice
	 *    (redirecting would loop, or sign the user straight back in).
	 *  - allow_local_login is enabled AND either ?local=1 is set or the local
	 *    login form is being submitted.
	 *
	 * @return void
	 */
	public static function maybe_force_sso(): void {
		$plugin = Plugin::get_instance();

		// Feature must be explicitly enabled.
		if ( ! (bool) $plugin->get_option( Plugin::OPTION_AUTO_REDIRECT, false ) ) {
			return;
		}

		// Already logged in — nothing to do.
		if ( is_user_logged_in() ) {
			return;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$action = isset( $_GET['action'] ) ? sanitize_key( $_GET['action'] ) : '';

		if ( in_array( $action, self::FORCE_SSO_EXEMPT_ACTIONS, true ) ) {
			return;
		}

		// A failed SSO attempt lands on wp-login.php?sso_error=…; redirecting
		// again would loop and hide the error. After logging out, redirecting
		// would sign the user straight back in through their Microsoft session.
		// The form shown in these cases cannot be used to log in locally: its
		// POST is redirected below unless local login is allowed.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( isset( $_GET['sso_error'] ) || isset( $_GET['loggedout'] ) ) {
			return;
		}

		// Allow a local-login bypass so admins can recover access if SSO breaks.
		// The bypass requires the ?local=1 query parameter. The login form posts
		// back to wp-login.php without it, so the submission is let through too.
		$allow_local = Plugin::is_local_login_allowed();
		$is_post     = isset( $_SERVER['REQUEST_METHOD'] ) && 'POST' === $_SERVER['REQUEST_METHOD'];
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$is_local = isset( $_GET['local'] ) && '1' === $_GET['local'];

		if ( $allow_local && ( $is_local || $is_post ) ) {
			return;
		}

		wp_safe_redirect( self::get_login_url() );
		exit;
	}

	/**
	 * Return the URL that starts the SSO flow.
	 *
	 * Carries the current request's redirect_to parameter along so the user
	 * ends up on the page they were heading to before they had to log in.
	 *
	 * @return string URL of the /sso/login endpoint.
	 */
	public static function get_login_url(): string {
		$url         = home_url( '/sso/login' );
		$redirect_to = self::get_requested_redirect();

		if ( '' !== $redirect_to ) {
			$url = add_query_arg( 'redirect_to', rawurlencode( $redirect_to ), $url );
		}

		return $url;
	}

	/**
	 * Send users who signed in with SSO through the Entra logout endpoint.
	 *
	 * Hooked on the logout_url filter. Only active when single logout is
	 * enabled in the settings, and only for sessions that started with SSO,
	 * so local accounts keep the normal WordPress logout.
	 *
	 * @param string $logout_url Default WordPress logout URL.
	 *
	 * @return string Logout URL to use.
	 */
	public static function filter_logout_url( $logout_url ) {
		if ( ! (bool) get_option( Plugin::OPTION_SINGLE_LOGOUT, false ) ) {
			return $logout_url;
		}

		$user_id = get_current_user_id();

		if ( ! $user_id || 'oidc' !== User_Meta::get( $user_id, User_Meta::LOGIN_METHOD ) ) {
			return $logout_url;
		}

		return wp_nonce_url( home_url( '/sso/logout' ), 'log-out' );
	}

	// -------------------------------------------------------------------------
	// Internal helpers
	// -------------------------------------------------------------------------

	/**
	 * Find or create a WordPress user from IdP claims, then log them in.
	 *
	 * @param array  $claims      Normalised user claims (sub, email, given_name, …).
	 * @param string $protocol    Authentication protocol used — stored as user meta.
	 * @param string $redirect_to Destination stored when the login was started.
	 *
	 * @return void
	 */
	private static function authenticate_user( array $claims, string $protocol, string $redirect_to = '' ): void {
		// Delegate user provisioning / lookup to User_Handler.
		// find_or_create() accepts only the claims array; protocol is stored separately below.
		$user_id = User_Handler::find_or_create( $claims );

		if ( is_wp_error( $user_id ) ) {
			if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
				// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Intentional debug logging when WP_DEBUG is enabled
				error_log( 'SFME user provisioning error: ' . $user_id->get_error_message() );
			}

			// Refused links get their own code so the administrator can tell
			// them apart from a failed account creation in the error log.
			$link_errors = array( 'sfme_link_conflict', 'sfme_link_privileged' );
			$error_code  = in_array( $user_id->get_error_code(), $link_errors, true ) ? $user_id->get_error_code() : 'user_provision_failed';

			self::redirect_with_error( $error_code );
			return;
		}

		$user = $user_id ? get_userdata( $user_id ) : false;

		if ( ! $user ) {
			self::redirect_with_error( 'user_not_found' );
			return;
		}

		// Security: reset the rate-limit counter on successful authentication
		// so legitimate users are not penalised for previous failed attempts.
		Rate_Limiter::reset( self::get_client_ip() );

		// Record which authentication protocol was used for this login.
		User_Meta::update( $user_id, User_Meta::LOGIN_METHOD, $protocol );

		// Establish the WordPress session.
		wp_set_current_user( $user_id );
		wp_set_auth_cookie( $user_id, false );

		// Fire the core login action so audit logs, session managers, 2FA and
		// other plugins that listen for logins also see SSO logins.
		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook.
		do_action( 'wp_login', $user->user_login, $user );

		/**
		 * Fires after a user has been authenticated via Entra SSO.
		 *
		 * @param int    $user_id  WordPress user ID.
		 * @param array  $claims   Normalised IdP claims.
		 * @param string $protocol Authentication protocol used ('oidc').
		 */
		do_action( 'sfme_user_authenticated', $user_id, $claims, $protocol );

		wp_safe_redirect( self::get_redirect_url( $redirect_to, $user_id ) );
		exit;
	}

	/**
	 * Redirect to the login page with an SSO error code.
	 *
	 * Logs the error persistently via Error_Logger and redirects the
	 * browser to wp-login.php with the error code as a query parameter
	 * so the login page can display a user-facing message.
	 *
	 * @param string $code Machine-readable error code (no spaces).
	 *
	 * @return void
	 */
	private static function redirect_with_error( string $code ): void {
		// Log the error persistently for admin review.
		Error_Logger::log(
			$code,
			Error_Logger::get_error_label( $code ),
			'login_handler'
		);

		// Redirect to wp-login.php so the error message is visible,
		// rather than redirecting to the homepage where no feedback
		// is displayed.
		$url = add_query_arg( 'sso_error', rawurlencode( $code ), wp_login_url() );
		wp_safe_redirect( $url );
		exit;
	}

	/**
	 * Determine the post-login redirect URL.
	 *
	 * Uses the destination stored when the login was started and falls back
	 * to the admin dashboard. The result is validated to prevent open
	 * redirects, including after the filter has run.
	 *
	 * @param string $stored  Destination stored against the OAuth state.
	 * @param int    $user_id ID of the user who just logged in.
	 *
	 * @return string Validated, safe redirect URL.
	 */
	private static function get_redirect_url( string $stored, int $user_id ): string {
		$default = admin_url();

		// Security: wp_validate_redirect() only permits same-host URLs.
		$redirect_to = '' !== $stored ? wp_validate_redirect( $stored, $default ) : $default;

		/**
		 * Filters where a user is sent after a successful SSO login.
		 *
		 * @param string $redirect_to Destination URL.
		 * @param int    $user_id     ID of the user who just logged in.
		 * @param string $stored      Destination requested before the login, or ''.
		 */
		$redirect_to = (string) apply_filters( 'sfme_login_redirect', $redirect_to, $user_id, $stored );

		return wp_validate_redirect( $redirect_to, $default );
	}

	/**
	 * Return the error code Microsoft sent to the callback, if any.
	 *
	 * WordPress removes $_GET['error'] whenever a rewrite rule matches the
	 * request (see WP::parse_request()), which is always the case for
	 * /sso/callback, so the value is read from the raw query string.
	 *
	 * @return string Sanitized error code, or an empty string when absent.
	 */
	private static function get_idp_error(): string {
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Parsed below; only the error key is used and it is passed through sanitize_key().
		$query = isset( $_SERVER['QUERY_STRING'] ) ? wp_unslash( $_SERVER['QUERY_STRING'] ) : '';

		wp_parse_str( (string) $query, $params );

		return isset( $params['error'] ) && is_string( $params['error'] )
			? sanitize_key( $params['error'] )
			: '';
	}

	/**
	 * Read and validate the redirect_to parameter of the current request.
	 *
	 * @return string Same-site URL, or an empty string when absent or unsafe.
	 */
	private static function get_requested_redirect(): string {
		// Security (M-2): use $_GET only — $_REQUEST merges cookies which could
		// be abused for session fixation in edge cases.
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Standard WordPress redirect_to parameter; validated by wp_validate_redirect() below.
		$redirect_to = isset( $_GET['redirect_to'] )
			? sanitize_url( wp_unslash( $_GET['redirect_to'] ) )
			: '';
		// phpcs:enable WordPress.Security.NonceVerification.Recommended

		if ( '' === $redirect_to ) {
			return '';
		}

		return wp_validate_redirect( $redirect_to, '' );
	}

	/**
	 * Obtain the client IP address for rate-limiting purposes.
	 *
	 * See Rate_Limiter::get_client_ip() for how the address is resolved.
	 *
	 * @return string IP address string, or an empty string when unavailable.
	 */
	private static function get_client_ip(): string {
		return Rate_Limiter::get_client_ip();
	}

	/**
	 * Check whether the minimum SSO configuration is present.
	 *
	 * OIDC requires a tenant ID. Protocol-specific requirements
	 * (client_id/secret) are validated by OIDC_Client.
	 *
	 * @return bool
	 */
	private static function is_sso_configured(): bool {
		$plugin    = Plugin::get_instance();
		$tenant_id = (string) $plugin->get_option( Plugin::OPTION_TENANT_ID, '' );

		return '' !== $tenant_id;
	}
}
