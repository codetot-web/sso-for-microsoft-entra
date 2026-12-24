<?php
/**
 * Tests for the database upgrade routines.
 *
 * @package SFME\Tests
 */

use PHPUnit\Framework\TestCase;
use SFME\Plugin;
use SFME\Upgrader;

/**
 * Upgrader unit tests.
 *
 * The stored version starts at 2 so only upgrade step 3 runs.
 */
class Test_Upgrader extends TestCase {

	/**
	 * Reset the option store before each test.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();

		$GLOBALS['_sfme_options'] = array( Upgrader::DB_VERSION_OPTION => 2 );
	}

	/**
	 * Sites with Force SSO on get Allow Local Login switched on.
	 *
	 * @return void
	 */
	public function test_v3_enables_local_login_when_force_sso_is_on(): void {
		$GLOBALS['_sfme_options'][ Plugin::OPTION_AUTO_REDIRECT ]     = 1;
		$GLOBALS['_sfme_options'][ Plugin::OPTION_ALLOW_LOCAL_LOGIN ] = 0;

		Upgrader::maybe_upgrade();

		$this->assertSame( 1, get_option( Plugin::OPTION_ALLOW_LOCAL_LOGIN ) );
		$this->assertSame( Upgrader::DB_VERSION, get_option( Upgrader::DB_VERSION_OPTION ) );
	}

	/**
	 * Sites without Force SSO keep their saved choice.
	 *
	 * @return void
	 */
	public function test_v3_keeps_saved_choice_when_force_sso_is_off(): void {
		$GLOBALS['_sfme_options'][ Plugin::OPTION_AUTO_REDIRECT ]     = 0;
		$GLOBALS['_sfme_options'][ Plugin::OPTION_ALLOW_LOCAL_LOGIN ] = 0;

		Upgrader::maybe_upgrade();

		$this->assertSame( 0, get_option( Plugin::OPTION_ALLOW_LOCAL_LOGIN ) );
	}

	/**
	 * The step runs once: switching the option off afterwards is respected.
	 *
	 * @return void
	 */
	public function test_v3_does_not_run_again(): void {
		$GLOBALS['_sfme_options'][ Plugin::OPTION_AUTO_REDIRECT ] = 1;

		Upgrader::maybe_upgrade();
		update_option( Plugin::OPTION_ALLOW_LOCAL_LOGIN, 0 );
		Upgrader::maybe_upgrade();

		$this->assertSame( 0, get_option( Plugin::OPTION_ALLOW_LOCAL_LOGIN ) );
	}
}
