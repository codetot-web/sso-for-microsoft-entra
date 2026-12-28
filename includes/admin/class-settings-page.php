<?php
/**
 * Registers and renders the plugin's admin settings page.
 *
 * Uses the WordPress Settings API to handle option persistence so that
 * data goes through the standard sanitize → save cycle with nonce
 * verification provided by settings_fields().
 *
 * @package SFME\Admin
 */

namespace SFME\Admin;

defined( 'ABSPATH' ) || exit;

use SFME\Logging\Error_Logger;

/**
 * Class Settings_Page
 *
 * Manages the Settings > Entra SSO admin page, its sections, and all
 * field registrations.
 */
class Settings_Page {

	/**
	 * WordPress Settings API option group name.
	 *
	 * @var string
	 */
	const OPTION_GROUP = 'sfme_settings';

	/**
	 * Menu slug for the settings page.
	 *
	 * @var string
	 */
	const PAGE_SLUG = 'sso-for-microsoft-entra';

	// -------------------------------------------------------------------------
	// Bootstrap
	// -------------------------------------------------------------------------

	/**
	 * Register all admin hooks needed by this class.
	 *
	 * @return void
	 */
	public static function register(): void {
		add_action( 'admin_menu', array( self::class, 'add_menu_page' ) );
		add_action( 'admin_init', array( self::class, 'register_settings' ) );
		add_action( 'admin_enqueue_scripts', array( self::class, 'enqueue_assets' ) );
		// L3: wp_ajax_sfme_import_metadata is already registered by Plugin::init().
		// Do not add it here to avoid a duplicate hook that fires the handler twice.

		Admin_Notices::register();
	}

	// -------------------------------------------------------------------------
	// Menu
	// -------------------------------------------------------------------------

	/**
	 * Register the settings page under the Settings menu.
	 *
	 * @return void
	 */
	public static function add_menu_page(): void {
		$hook = add_options_page(
			__( 'Microsoft Entra SSO', 'sso-for-microsoft-entra' ),
			__( 'Entra SSO', 'sso-for-microsoft-entra' ),
			'manage_options',
			self::PAGE_SLUG,
			array( self::class, 'render_page' )
		);

		// Add contextual help tabs to the settings page.
		if ( $hook ) {
			add_action( 'load-' . $hook, array( self::class, 'add_help_tabs' ) );
		}
	}

	/**
	 * Register contextual help tabs on the settings page.
	 *
	 * @return void
	 */
	public static function add_help_tabs(): void {
		$screen = get_current_screen();
		if ( ! $screen ) {
			return;
		}

		$screen->add_help_tab(
			array(
				'id'      => 'sfme_help_quick_start',
				'title'   => __( 'Quick Start', 'sso-for-microsoft-entra' ),
				'content' => self::get_help_quick_start(),
			)
		);

		$screen->add_help_tab(
			array(
				'id'      => 'sfme_help_azure_setup',
				'title'   => __( 'Azure Setup', 'sso-for-microsoft-entra' ),
				'content' => self::get_help_azure_setup(),
			)
		);

		$screen->add_help_tab(
			array(
				'id'      => 'sfme_help_troubleshooting',
				'title'   => __( 'Troubleshooting', 'sso-for-microsoft-entra' ),
				'content' => self::get_help_troubleshooting(),
			)
		);

		$screen->set_help_sidebar(
			'<p><strong>' . esc_html__( 'Resources', 'sso-for-microsoft-entra' ) . '</strong></p>'
			. '<p><a href="https://portal.azure.com" target="_blank">' . esc_html__( 'Azure Portal', 'sso-for-microsoft-entra' ) . '</a></p>'
			. '<p><a href="https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/add-application-portal-setup-sso" target="_blank">' . esc_html__( 'Microsoft Docs', 'sso-for-microsoft-entra' ) . '</a></p>'
		);
	}

	/**
	 * Quick Start help tab content.
	 *
	 * @return string
	 */
	private static function get_help_quick_start(): string {
		return '<h3>' . esc_html__( 'Quick Start', 'sso-for-microsoft-entra' ) . '</h3>'
			. '<ol>'
			. '<li>' . esc_html__( 'In Azure Portal, go to App registrations → + New registration.', 'sso-for-microsoft-entra' ) . '</li>'
			. '<li>' . esc_html__( 'Set Redirect URI (Web) to:', 'sso-for-microsoft-entra' ) . ' <code>' . esc_url( home_url( '/sso/callback' ) ) . '</code></li>'
			. '<li>' . esc_html__( 'Copy the Application (client) ID and Directory (tenant) ID from the overview page.', 'sso-for-microsoft-entra' ) . '</li>'
			. '<li>' . esc_html__( 'Go to Certificates & secrets → + New client secret → copy the Value.', 'sso-for-microsoft-entra' ) . '</li>'
			. '<li>' . esc_html__( 'Enter Tenant ID, Client ID, and Client Secret in Settings → Entra SSO. Click Save Changes.', 'sso-for-microsoft-entra' ) . '</li>'
			. '<li>' . esc_html__( 'Test in an incognito window — click "Sign in with Microsoft" on the login page.', 'sso-for-microsoft-entra' ) . '</li>'
			. '</ol>';
	}

	/**
	 * Azure Setup help tab content.
	 *
	 * @return string
	 */
	private static function get_help_azure_setup(): string {
		return '<h3>' . esc_html__( 'Azure App Registration', 'sso-for-microsoft-entra' ) . '</h3>'
			. '<ol>'
			. '<li>' . esc_html__( 'Sign in to the Azure Portal → Microsoft Entra ID → App registrations → + New registration.', 'sso-for-microsoft-entra' ) . '</li>'
			. '<li>' . esc_html__( 'Name: "WordPress SSO", Account type: Single tenant, Redirect URI: Web →', 'sso-for-microsoft-entra' ) . ' <code>' . esc_url( home_url( '/sso/callback' ) ) . '</code></li>'
			. '<li>' . esc_html__( 'Copy the Application (client) ID and Directory (tenant) ID from the overview page.', 'sso-for-microsoft-entra' ) . '</li>'
			. '<li>' . esc_html__( 'Go to Certificates & secrets → + New client secret → copy the Value immediately.', 'sso-for-microsoft-entra' ) . '</li>'
			. '<li>' . esc_html__( 'Go to API permissions → + Add permission → Microsoft Graph → Delegated: openid, profile, email.', 'sso-for-microsoft-entra' ) . '</li>'
			. '</ol>'
			. '<p>' . esc_html__( 'Enter Tenant ID, Client ID, and Client Secret in the Connection section below.', 'sso-for-microsoft-entra' ) . '</p>';
	}

	/**
	 * Troubleshooting help tab content.
	 *
	 * @return string
	 */
	private static function get_help_troubleshooting(): string {
		return '<h3>' . esc_html__( 'Common Issues', 'sso-for-microsoft-entra' ) . '</h3>'
			. '<dl>'
			. '<dt><strong>AADSTS50011</strong> — ' . esc_html__( 'Redirect URI mismatch', 'sso-for-microsoft-entra' ) . '</dt>'
			. '<dd>' . esc_html__( 'The redirect URI in Azure must exactly match the Redirect URI shown in Connection settings (including protocol and trailing slash).', 'sso-for-microsoft-entra' ) . '</dd>'
			. '<dt><strong>AADSTS700016</strong> �� ' . esc_html__( 'Application not found', 'sso-for-microsoft-entra' ) . '</dt>'
			. '<dd>' . esc_html__( 'The Tenant ID or Client ID is incorrect. Re-copy from Azure Portal → App registrations → Overview.', 'sso-for-microsoft-entra' ) . '</dd>'
			. '<dt><strong>' . esc_html__( 'Rate limited', 'sso-for-microsoft-entra' ) . '</strong></dt>'
			. '<dd>' . esc_html__( 'Wait for the rate limit window to expire, or adjust Max Attempts / Window in the Rate Limiting section below.', 'sso-for-microsoft-entra' ) . '</dd>'
			. '</dl>'
			. '<p>' . esc_html__( 'Enable WP_DEBUG_LOG in wp-config.php and check wp-content/debug.log for detailed error messages.', 'sso-for-microsoft-entra' ) . '</p>';
	}

	// -------------------------------------------------------------------------
	// Asset enqueueing
	// -------------------------------------------------------------------------

	/**
	 * Enqueue admin JS and CSS only on the plugin's own settings page.
	 *
	 * @param string $hook_suffix Current admin page hook suffix.
	 * @return void
	 */
	public static function enqueue_assets( string $hook_suffix ): void {
		// add_options_page() generates 'settings_page_{slug}'.
		if ( 'settings_page_' . self::PAGE_SLUG !== $hook_suffix ) {
			return;
		}

		$plugin_url = SFME_PLUGIN_URL;
		$version    = SFME_VERSION;

		wp_enqueue_style(
			'sfme-admin',
			$plugin_url . 'assets/admin.css',
			array(),
			$version
		);

		wp_enqueue_script(
			'sfme-admin',
			$plugin_url . 'assets/admin.js',
			array(),
			$version,
			true
		);

		wp_localize_script(
			'sfme-admin',
			'sfme_admin',
			array(
				'ajax_url'      => admin_url( 'admin-ajax.php' ),
				'nonce'         => wp_create_nonce( 'sfme_admin_nonce' ),
				'dismiss_nonce' => wp_create_nonce( 'sfme_dismiss_notice' ),
				'strings'       => array(
					'show_secret' => __( 'Show', 'sso-for-microsoft-entra' ),
					'hide_secret' => __( 'Hide', 'sso-for-microsoft-entra' ),
				),
			)
		);
	}

	// -------------------------------------------------------------------------
	// Settings registration
	// -------------------------------------------------------------------------

	/**
	 * Register all settings, sections, and fields via the Settings API.
	 *
	 * @return void
	 */
	public static function register_settings(): void {
		// --- Section: Connection ---
		add_settings_section(
			'sfme_section_connection',
			__( 'Connection', 'sso-for-microsoft-entra' ),
			array( self::class, 'render_section_connection' ),
			self::PAGE_SLUG
		);

		register_setting(
			self::OPTION_GROUP,
			\SFME\Plugin::OPTION_TENANT_ID,
			array(
				'sanitize_callback' => array( Settings_Fields::class, 'sanitize_tenant_id' ),
				'default'           => '',
			)
		);
		register_setting(
			self::OPTION_GROUP,
			\SFME\Plugin::OPTION_CLIENT_ID,
			array(
				'sanitize_callback' => array( Settings_Fields::class, 'sanitize_client_id' ),
				'default'           => '',
			)
		);
		register_setting(
			self::OPTION_GROUP,
			\SFME\Plugin::OPTION_CLIENT_SECRET,
			array(
				'sanitize_callback' => array( self::class, 'sanitize_client_secret' ),
				'default'           => '',
			)
		);

		foreach ( Settings_Fields::connection_fields() as $field ) {
			add_settings_field(
				$field['id'],
				esc_html( $field['label'] ),
				array( self::class, 'render_field' ),
				self::PAGE_SLUG,
				'sfme_section_connection',
				$field
			);
		}

		// --- Section: Authentication ---
		add_settings_section(
			'sfme_section_authentication',
			__( 'Authentication', 'sso-for-microsoft-entra' ),
			array( self::class, 'render_section_authentication' ),
			self::PAGE_SLUG
		);

		// M1: boolean checkbox options must use absint() so only 0 or 1 is stored.
		register_setting(
			self::OPTION_GROUP,
			\SFME\Plugin::OPTION_AUTO_REDIRECT,
			array( 'sanitize_callback' => 'absint' )
		);
		register_setting(
			self::OPTION_GROUP,
			\SFME\Plugin::OPTION_ALLOW_LOCAL_LOGIN,
			array(
				'sanitize_callback' => 'absint',
				'default'           => 1,
			)
		);
		register_setting(
			self::OPTION_GROUP,
			\SFME\Plugin::OPTION_SINGLE_LOGOUT,
			array( 'sanitize_callback' => 'absint' )
		);

		foreach ( Settings_Fields::authentication_fields() as $field ) {
			add_settings_field(
				$field['id'],
				esc_html( $field['label'] ),
				array( self::class, 'render_field' ),
				self::PAGE_SLUG,
				'sfme_section_authentication',
				$field
			);
		}

		// --- Section: User Provisioning ---
		add_settings_section(
			'sfme_section_provisioning',
			__( 'User Provisioning', 'sso-for-microsoft-entra' ),
			array( self::class, 'render_section_provisioning' ),
			self::PAGE_SLUG
		);

		register_setting(
			self::OPTION_GROUP,
			\SFME\Plugin::OPTION_USER_PROVISIONING,
			array( 'sanitize_callback' => 'absint' )
		);
		register_setting(
			self::OPTION_GROUP,
			\SFME\Plugin::OPTION_LINK_PRIVILEGED,
			array( 'sanitize_callback' => 'absint' )
		);

		foreach ( Settings_Fields::provisioning_fields() as $field ) {
			add_settings_field(
				$field['id'],
				esc_html( $field['label'] ),
				array( self::class, 'render_field' ),
				self::PAGE_SLUG,
				'sfme_section_provisioning',
				$field
			);
		}

		// --- Section: Login Customization ---
		add_settings_section(
			'sfme_section_customization',
			__( 'Login Customization', 'sso-for-microsoft-entra' ),
			array( self::class, 'render_section_customization' ),
			self::PAGE_SLUG
		);

		register_setting(
			self::OPTION_GROUP,
			'sfme_button_text',
			array(
				'sanitize_callback' => 'sanitize_text_field',
				'default'           => __( 'Sign in with Microsoft', 'sso-for-microsoft-entra' ),
			)
		);
		register_setting(
			self::OPTION_GROUP,
			'sfme_button_style',
			array(
				'sanitize_callback' => 'sanitize_text_field',
				'default'           => 'default',
			)
		);

		foreach ( Settings_Fields::customization_fields() as $field ) {
			add_settings_field(
				$field['id'],
				esc_html( $field['label'] ),
				array( self::class, 'render_field' ),
				self::PAGE_SLUG,
				'sfme_section_customization',
				$field
			);
		}

		// --- Section: Rate Limiting ---
		add_settings_section(
			'sfme_section_rate_limiting',
			__( 'Rate Limiting', 'sso-for-microsoft-entra' ),
			array( self::class, 'render_section_rate_limiting' ),
			self::PAGE_SLUG
		);

		register_setting(
			self::OPTION_GROUP,
			\SFME\Plugin::OPTION_RATE_LIMIT_MAX,
			array(
				'sanitize_callback' => array( Settings_Fields::class, 'sanitize_positive_int' ),
				'default'           => 5,
			)
		);
		register_setting(
			self::OPTION_GROUP,
			\SFME\Plugin::OPTION_RATE_LIMIT_WINDOW,
			array(
				'sanitize_callback' => array( Settings_Fields::class, 'sanitize_positive_int' ),
				'default'           => 900,
			)
		);

		foreach ( Settings_Fields::rate_limiting_fields() as $field ) {
			add_settings_field(
				$field['id'],
				esc_html( $field['label'] ),
				array( self::class, 'render_field' ),
				self::PAGE_SLUG,
				'sfme_section_rate_limiting',
				$field
			);
		}

		// Handle clear-log action before any output.
		add_action( 'admin_init', array( self::class, 'handle_clear_log' ) );
	}

	// -------------------------------------------------------------------------
	// Sanitization
	// -------------------------------------------------------------------------

	/**
	 * Sanitize and encrypt the client secret before it is stored.
	 *
	 * An empty submission means "keep existing value".
	 *
	 * @param mixed $value Raw posted value.
	 * @return string Encrypted secret, or the previously stored encrypted value.
	 */
	public static function sanitize_client_secret( $value ): string {
		$value = (string) $value;

		// Empty means the user left the field blank — preserve the existing value.
		if ( '' === $value ) {
			return (string) get_option( \SFME\Plugin::OPTION_CLIENT_SECRET, '' );
		}

		return \SFME\Security\Encryption::encrypt( $value );
	}

	// -------------------------------------------------------------------------
	// Section render callbacks
	// -------------------------------------------------------------------------

	/**
	 * Render intro text for the Connection section.
	 *
	 * @return void
	 */
	public static function render_section_connection(): void {
		echo '<p>' . esc_html__( 'Enter the Azure app registration credentials. All values are required for SSO to function.', 'sso-for-microsoft-entra' ) . '</p>';
	}

	/**
	 * Render intro text for the Authentication section.
	 *
	 * @return void
	 */
	public static function render_section_authentication(): void {
		echo '<p>' . esc_html__( 'Choose how users authenticate against Microsoft Entra ID.', 'sso-for-microsoft-entra' ) . '</p>';
	}

	/**
	 * Render intro text for the User Provisioning section.
	 *
	 * @return void
	 */
	public static function render_section_provisioning(): void {
		echo '<p>' . esc_html__( 'Control how WordPress accounts are created and maintained for Entra users.', 'sso-for-microsoft-entra' ) . '</p>';
	}

	/**
	 * Render intro text for the Login Customization section.
	 *
	 * @return void
	 */
	public static function render_section_customization(): void {
		echo '<p>' . esc_html__( 'Customise the appearance of the Microsoft sign-in button on the login page.', 'sso-for-microsoft-entra' ) . '</p>';
	}

	/**
	 * Render intro text for the Rate Limiting section.
	 *
	 * @return void
	 */
	public static function render_section_rate_limiting(): void {
		echo '<p>' . esc_html__( 'Control how many SSO login attempts are allowed per IP address within a time window.', 'sso-for-microsoft-entra' ) . '</p>';
	}

	/**
	 * Render the Error Log section.
	 *
	 * Displays recent SSO error entries in a table and provides a
	 * "Clear Log" button. The section is rendered outside the main
	 * settings form so it does not interfere with the Settings API.
	 *
	 * @return void
	 */
	public static function render_section_error_log(): void {
		// Render the error log table outside the settings form.
		// The section is registered via add_settings_section but we
		// override the default rendering by hooking into the section
		// callback and closing/reopening the form.
		?>
		</td></tr></tbody></table>

		<?php self::render_error_log_table(); ?>

		<table class="form-table" role="presentation"><tbody><tr><td>
		<?php
	}

	/**
	 * Render the Logs tab content — error log table without form wrapping.
	 *
	 * Called from the Logs tab in admin-settings.php. Renders only the
	 * error log table and the Clear Log button, without any settings form.
	 *
	 * @return void
	 */
	public static function render_logs_tab(): void {
		self::render_error_log_table();
	}

	/**
	 * Handle the "Clear Log" action.
	 *
	 * Verifies the nonce and clears all entries from the error log table.
	 * Redirects back to the settings page with a success or error message.
	 *
	 * @return void
	 */
	public static function handle_clear_log(): void {
		if ( ! isset( $_GET['sfme_clear_log'] ) || ! isset( $_GET['_wpnonce'] ) ) {
			return;
		}

		if ( ! wp_verify_nonce( sanitize_key( wp_unslash( $_GET['_wpnonce'] ) ), 'sfme_clear_log' ) ) {
			wp_die( esc_html__( 'Security check failed.', 'sso-for-microsoft-entra' ) );
		}

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have sufficient permissions.', 'sso-for-microsoft-entra' ) );
		}

		$result = Error_Logger::clear_logs();

		if ( false === $result ) {
			add_settings_error(
				'sfme_settings',
				'sfme_clear_log_failed',
				__( 'Failed to clear the error log.', 'sso-for-microsoft-entra' ),
				'error'
			);
		} else {
			add_settings_error(
				'sfme_settings',
				'sfme_clear_log_success',
				__( 'Error log cleared successfully.', 'sso-for-microsoft-entra' ),
				'success'
			);
		}

		wp_safe_redirect( add_query_arg( 'settings-updated', '1', remove_query_arg( array( 'sfme_clear_log', '_wpnonce' ) ) ) );
		exit;
	}

	/**
	 * Render the error log table HTML.
	 *
	 * Displays the most recent 50 log entries in a styled table with
	 * columns for date, error code, message, IP address, and user agent.
	 *
	 * @return void
	 */
	private static function render_error_log_table(): void {
		$logs      = Error_Logger::get_logs( 10, 0 );
		$count     = Error_Logger::get_log_count();
		$clear_url = wp_nonce_url(
			add_query_arg( 'sfme_clear_log', '1' ),
			'sfme_clear_log'
		);
		?>
		<div class="sfme-error-log-section">
			<p>
				<?php
				printf(
					/* translators: %1$d: number of displayed entries, %2$d: total number of entries */
					esc_html__( 'Showing the most recent %1$d of %2$d total SSO error entries.', 'sso-for-microsoft-entra' ),
					esc_html( min( 50, $count ) ),
					esc_html( $count )
				);
				?>
			</p>

			<?php if ( ! empty( $logs ) ) : ?>
				<table class="wp-list-table widefat fixed striped">
					<thead>
						<tr>
							<th scope="col" style="width:160px;"><?php esc_html_e( 'Date', 'sso-for-microsoft-entra' ); ?></th>
							<th scope="col" style="width:140px;"><?php esc_html_e( 'Error Code', 'sso-for-microsoft-entra' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Message', 'sso-for-microsoft-entra' ); ?></th>
							<th scope="col" style="width:130px;"><?php esc_html_e( 'IP Address', 'sso-for-microsoft-entra' ); ?></th>
							<th scope="col"><?php esc_html_e( 'User Agent', 'sso-for-microsoft-entra' ); ?></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $logs as $entry ) : ?>
							<tr>
								<td><?php echo esc_html( $entry->created_at ); ?></td>
								<td><code><?php echo esc_html( $entry->error_code ); ?></code></td>
								<td><?php echo esc_html( $entry->error_message ); ?></td>
								<td><?php echo esc_html( $entry->ip_address ); ?></td>
								<td style="max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="<?php echo esc_attr( $entry->user_agent ); ?>">
									<?php echo esc_html( $entry->user_agent ); ?>
								</td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>

				<p>
					<a href="<?php echo esc_url( $clear_url ); ?>" class="button button-secondary" onclick="return confirm('<?php echo esc_js( __( 'Are you sure you want to clear all error log entries?', 'sso-for-microsoft-entra' ) ); ?>');">
						<?php esc_html_e( 'Clear Log', 'sso-for-microsoft-entra' ); ?>
					</a>
				</p>
			<?php else : ?>
				<p><em><?php esc_html_e( 'No SSO errors have been logged yet.', 'sso-for-microsoft-entra' ); ?></em></p>
			<?php endif; ?>
		</div>
		<?php
	}

	// -------------------------------------------------------------------------
	// Field render callbacks
	// -------------------------------------------------------------------------

	/**
	 * Generic field render dispatcher — delegates based on field type.
	 *
	 * @param array $field Field definition from Settings_Fields.
	 * @return void
	 */
	public static function render_field( array $field ): void {
		$type  = $field['type'] ?? 'text';
		$id    = $field['id'] ?? '';
		$value = get_option( $id, $field['default'] ?? '' );
		$desc  = $field['description'] ?? '';

		switch ( $type ) {
			case 'text':
				printf(
					'<input type="text" id="%1$s" name="%1$s" value="%2$s" class="regular-text" />',
					esc_attr( $id ),
					esc_attr( (string) $value )
				);
				break;

			case 'number':
				printf(
					'<input type="number" id="%1$s" name="%1$s" value="%2$s" class="small-text" min="%3$s" />',
					esc_attr( $id ),
					esc_attr( (string) $value ),
					esc_attr( (string) ( $field['min'] ?? '1' ) )
				);
				break;

			case 'password':
				// Never output the encrypted blob into the field; show a placeholder.
				$has_value = '' !== (string) $value;
				printf(
					'<div class="sfme-secret-field">'
					. '<input type="password" id="%1$s" name="%1$s" value="" class="regular-text" autocomplete="new-password" placeholder="%2$s" />'
					. '<button type="button" class="button sfme-toggle-secret" data-target="%1$s">%3$s</button>'
					. '</div>',
					esc_attr( $id ),
					$has_value
						? esc_attr__( '(saved — enter new value to replace)', 'sso-for-microsoft-entra' )
						: esc_attr__( 'Enter client secret', 'sso-for-microsoft-entra' ),
					esc_html__( 'Show', 'sso-for-microsoft-entra' )
				);
				break;

			case 'readonly':
				// Uses /sso/callback front-end endpoint instead of wp-login.php.
				$redirect_uri = home_url( '/sso/callback' );
				printf(
					'<input type="text" id="%1$s" name="%1$s" value="%2$s" class="regular-text" readonly />',
					esc_attr( $id ),
					esc_attr( $redirect_uri )
				);
				break;

			case 'checkbox':
				printf(
					'<label><input type="checkbox" id="%1$s" name="%1$s" value="1" %2$s /> %3$s</label>',
					esc_attr( $id ),
					checked( '1', (string) $value, false ),
					esc_html( $desc )
				);
				$desc = ''; // already rendered inline.
				break;

			case 'radio':
				$options = $field['options'] ?? array();
				$output  = '';
				foreach ( $options as $option_value => $option_label ) {
					$output .= sprintf(
						'<label style="display:block;margin-bottom:4px"><input type="radio" name="%1$s" value="%2$s" %3$s /> %4$s</label>',
						esc_attr( $id ),
						esc_attr( $option_value ),
						checked( $option_value, (string) $value, false ),
						esc_html( $option_label )
					);
				}
				echo $output; // phpcs:ignore WordPress.Security.EscapeOutput -- already escaped above.
				break;

			case 'select':
				$options = $field['options'] ?? array();
				printf( '<select id="%1$s" name="%1$s">', esc_attr( $id ) );
				foreach ( $options as $option_value => $option_label ) {
					printf(
						'<option value="%1$s" %2$s>%3$s</option>',
						esc_attr( $option_value ),
						selected( $option_value, (string) $value, false ),
						esc_html( $option_label )
					);
				}
				echo '</select>';
				break;

		}

		if ( $desc ) {
			printf( '<p class="description">%s</p>', esc_html( $desc ) );
		}
	}

	// -------------------------------------------------------------------------
	// Page render
	// -------------------------------------------------------------------------

	/**
	 * Render the settings page with tabbed navigation.
	 *
	 * Two tabs:
	 *   - Settings (default) — the existing settings form via Settings API.
	 *   - Logs               — latest SSO error log entries.
	 *
	 * @return void
	 */
	public static function render_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have sufficient permissions to access this page.', 'sso-for-microsoft-entra' ) );
		}

		$current_tab = isset( $_GET['tab'] ) ? sanitize_key( $_GET['tab'] ) : 'settings'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended

		$template = SFME_PLUGIN_DIR . 'templates/admin-settings.php';

		if ( file_exists( $template ) ) {
			include $template;
		}
	}

	/**
	 * Render tab navigation for the settings page.
	 *
	 * @param string $current The active tab slug.
	 * @return void
	 */
	public static function render_tabs( string $current ): void {
		$tabs = array(
			'settings' => __( 'Settings', 'sso-for-microsoft-entra' ),
			'logs'     => __( 'Logs', 'sso-for-microsoft-entra' ),
		);

		$page = self::PAGE_SLUG;

		echo '<nav class="nav-tab-wrapper">';
		foreach ( $tabs as $tab => $label ) {
			$class = ( $tab === $current ) ? 'nav-tab nav-tab-active' : 'nav-tab';
			printf(
				'<a href="%s" class="%s">%s</a>',
				esc_url( add_query_arg( 'tab', $tab, admin_url( 'options-general.php?page=' . $page ) ) ),
				esc_attr( $class ),
				esc_html( $label )
			);
		}
		echo '</nav>';
	}
}
