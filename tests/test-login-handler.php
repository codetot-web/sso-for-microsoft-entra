<?php
/**
 * Tests for the URL helpers of the login flow handler.
 *
 * @package SFME\Tests
 */

use PHPUnit\Framework\TestCase;
use SFME\Login\Login_Handler;
use SFME\Plugin;
use SFME\User\User_Meta;

/**
 * Login_Handler unit tests.
 */
class Test_Login_Handler extends TestCase {

	/**
	 * Reset global state before each test.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();

		$GLOBALS['_sfme_options']         = array();
		$GLOBALS['_sfme_user_meta']       = array();
		$GLOBALS['_sfme_current_user_id'] = 0;

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Test fixture.
		$_GET = array();
	}

	/**
	 * Without a redirect_to parameter the plain endpoint URL is returned.
	 *
	 * @return void
	 */
	public function test_login_url_without_redirect(): void {
		$this->assertSame( 'https://example.test/sso/login', Login_Handler::get_login_url() );
	}

	/**
	 * A same-site redirect_to is carried over to the SSO endpoint.
	 *
	 * @return void
	 */
	public function test_login_url_keeps_same_site_redirect(): void {
		$_GET['redirect_to'] = 'https://example.test/members/?tab=1';

		$this->assertSame(
			'https://example.test/sso/login?redirect_to=' . rawurlencode( 'https://example.test/members/?tab=1' ),
			Login_Handler::get_login_url()
		);
	}

	/**
	 * An external redirect_to is dropped instead of being forwarded.
	 *
	 * @return void
	 */
	public function test_login_url_drops_external_redirect(): void {
		$_GET['redirect_to'] = 'https://evil.example/phish';

		$this->assertSame( 'https://example.test/sso/login', Login_Handler::get_login_url() );
	}

	/**
	 * The logout URL is untouched while single logout is disabled.
	 *
	 * @return void
	 */
	public function test_logout_url_unchanged_when_single_logout_disabled(): void {
		$GLOBALS['_sfme_current_user_id']                               = 7;
		$GLOBALS['_sfme_user_meta'][7][ User_Meta::LOGIN_METHOD ] = 'oidc';

		$this->assertSame( 'https://example.test/wp-login.php?action=logout', Login_Handler::filter_logout_url( 'https://example.test/wp-login.php?action=logout' ) );
	}

	/**
	 * Users who did not sign in with SSO keep the normal WordPress logout.
	 *
	 * @return void
	 */
	public function test_logout_url_unchanged_for_local_users(): void {
		$GLOBALS['_sfme_options'][ Plugin::OPTION_SINGLE_LOGOUT ] = 1;
		$GLOBALS['_sfme_current_user_id']                         = 7;

		$this->assertSame( 'https://example.test/wp-login.php?action=logout', Login_Handler::filter_logout_url( 'https://example.test/wp-login.php?action=logout' ) );
	}

	/**
	 * SSO users are sent to the /sso/logout endpoint with a log-out nonce.
	 *
	 * @return void
	 */
	public function test_logout_url_points_to_sso_logout_for_sso_users(): void {
		$GLOBALS['_sfme_options'][ Plugin::OPTION_SINGLE_LOGOUT ]       = 1;
		$GLOBALS['_sfme_current_user_id']                               = 7;
		$GLOBALS['_sfme_user_meta'][7][ User_Meta::LOGIN_METHOD ] = 'oidc';

		$this->assertSame(
			'https://example.test/sso/logout?_wpnonce=nonce-log-out',
			Login_Handler::filter_logout_url( 'https://example.test/wp-login.php?action=logout' )
		);
	}
}
