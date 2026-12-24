<?php
/**
 * Tests for the persistent error logger.
 *
 * @package SFME\Tests
 */

use PHPUnit\Framework\TestCase;
use SFME\Logging\Error_Logger;

/**
 * Error_Logger unit tests.
 */
class Test_Error_Logger extends TestCase {

	/**
	 * The purge cutoff is LOG_RETENTION_DAYS before the given time.
	 *
	 * @return void
	 */
	public function test_retention_cutoff_is_thirty_days_earlier(): void {
		$this->assertSame( 30, Error_Logger::LOG_RETENTION_DAYS );
		$this->assertSame( '2026-11-24 10:15:30', Error_Logger::get_retention_cutoff( '2026-12-24 10:15:30' ) );
	}

	/**
	 * The cutoff crosses month and year boundaries correctly.
	 *
	 * @return void
	 */
	public function test_retention_cutoff_crosses_year_boundary(): void {
		$this->assertSame( '2025-12-16 00:00:00', Error_Logger::get_retention_cutoff( '2026-01-15 00:00:00' ) );
	}
}
