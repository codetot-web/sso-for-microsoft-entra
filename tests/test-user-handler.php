<?php
/**
 * Tests for user resolution and account linking.
 *
 * @package SFME\Tests
 */

use PHPUnit\Framework\TestCase;
use SFME\User\User_Handler;

/**
 * User_Handler unit tests.
 */
class Test_User_Handler extends TestCase {

	/**
	 * Reset global state before each test.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();

		$GLOBALS['_sfme_actions'] = array();
		add_filter(
			'sfme_allow_email_linking',
			function () {
				return true;
			}
		);
	}

	/**
	 * Clean up filters after each test.
	 *
	 * @return void
	 */
	protected function tearDown(): void {
		remove_all_filters( 'sfme_allow_email_linking' );
		parent::tearDown();
	}

	/**
	 * Email linking is allowed by default when email_verified is absent.
	 *
	 * @return void
	 */
	public function test_email_linking_allowed_by_default(): void {
		$allowed = $this->call_is_email_linking_allowed( array( 'email' => 'test@example.com' ) );

		$this->assertTrue( $allowed );
	}

	/**
	 * Email linking is skipped when the filter returns false.
	 *
	 * @return void
	 */
	public function test_email_linking_disabled_by_filter(): void {
		add_filter(
			'sfme_allow_email_linking',
			function () {
				return false;
			}
		);

		$allowed = $this->call_is_email_linking_allowed( array( 'email' => 'test@example.com' ) );

		$this->assertFalse( $allowed );
	}

	/**
	 * Email linking is skipped when email_verified is false.
	 *
	 * @return void
	 */
	public function test_email_linking_skipped_when_unverified(): void {
		$allowed = $this->call_is_email_linking_allowed(
			array(
				'email'          => 'test@example.com',
				'email_verified' => false,
			)
		);

		$this->assertFalse( $allowed );
	}

	/**
	 * Email linking is allowed when email_verified is true.
	 *
	 * @return void
	 */
	public function test_email_linking_allowed_when_verified(): void {
		$allowed = $this->call_is_email_linking_allowed(
			array(
				'email'          => 'test@example.com',
				'email_verified' => true,
			)
		);

		$this->assertTrue( $allowed );
	}

	/**
	 * Email linking is skipped when Entra says the email domain is unverified.
	 *
	 * @return void
	 */
	public function test_email_linking_skipped_when_domain_owner_unverified(): void {
		$this->assertFalse( $this->call_is_email_linking_allowed( array( 'xms_edov' => false ) ) );
		$this->assertFalse( $this->call_is_email_linking_allowed( array( 'xms_edov' => 'false' ) ) );
		$this->assertTrue( $this->call_is_email_linking_allowed( array( 'xms_edov' => true ) ) );
		$this->assertTrue( $this->call_is_email_linking_allowed( array( 'xms_edov' => 'true' ) ) );
	}

	/**
	 * A user linked to another object ID is a conflict; an unlinked user or
	 * the same object ID is not.
	 *
	 * @return void
	 */
	public function test_conflicting_oid_detection(): void {
		$GLOBALS['_sfme_user_meta'] = array(
			7 => array( \SFME\User\User_Meta::ENTRA_OID => 'oid-original' ),
		);

		$method = new \ReflectionMethod( User_Handler::class, 'has_conflicting_oid' );
		$method->setAccessible( true );

		$this->assertTrue( $method->invoke( null, 7, 'oid-attacker' ) );
		$this->assertFalse( $method->invoke( null, 7, 'oid-original' ) );
		$this->assertFalse( $method->invoke( null, 8, 'oid-attacker' ) );

		$GLOBALS['_sfme_user_meta'] = array();
	}

	/**
	 * Accounts that can manage the site or its users are privileged.
	 *
	 * @return void
	 */
	public function test_privileged_user_detection(): void {
		$GLOBALS['_sfme_user_caps'] = array(
			1 => array( 'manage_options', 'edit_posts' ),
			2 => array( 'edit_posts', 'publish_posts' ),
			3 => array( 'promote_users' ),
		);

		$method = new \ReflectionMethod( User_Handler::class, 'is_privileged_user' );
		$method->setAccessible( true );

		$this->assertTrue( $method->invoke( null, new \WP_User( 1, 'admin@example.com' ) ) );
		$this->assertFalse( $method->invoke( null, new \WP_User( 2, 'author@example.com' ) ) );
		$this->assertTrue( $method->invoke( null, new \WP_User( 3, 'hr@example.com' ) ) );

		$GLOBALS['_sfme_user_caps'] = array();
	}

	/**
	 * Linking a privileged account by email is off by default and follows
	 * the setting, which the filter can override.
	 *
	 * @return void
	 */
	public function test_privileged_linking_is_off_by_default(): void {
		$method = new \ReflectionMethod( User_Handler::class, 'is_privileged_linking_allowed' );
		$method->setAccessible( true );

		$this->assertFalse( $method->invoke( null, 1, array() ) );

		update_option( \SFME\Plugin::OPTION_LINK_PRIVILEGED, 1 );
		$this->assertTrue( $method->invoke( null, 1, array() ) );

		add_filter(
			'sfme_allow_privileged_email_linking',
			function () {
				return false;
			}
		);
		$this->assertFalse( $method->invoke( null, 1, array() ) );

		remove_all_filters( 'sfme_allow_privileged_email_linking' );
		update_option( \SFME\Plugin::OPTION_LINK_PRIVILEGED, 0 );
	}

	/**
	 * Call the private is_email_linking_allowed() helper via reflection.
	 *
	 * @param array $claims Decoded identity claims.
	 * @return bool
	 */
	private function call_is_email_linking_allowed( array $claims ): bool {
		$method = new \ReflectionMethod( User_Handler::class, 'is_email_linking_allowed' );
		$method->setAccessible( true );
		return $method->invoke( null, $claims );
	}
}
