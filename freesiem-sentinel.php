<?php
/**
 * Plugin Name: freeSIEM Sentinel
 * Plugin URI: https://github.com/ssnanda/freesiem-sentinel
 * Description: Connects a WordPress site to freeSIEM Core for verification, local scanning, secure result uploads, command handling, and summary reporting.
 * Version: 1.0.170
 * Update URI: https://github.com/ssnanda/freesiem-sentinel
 * Author: freesiem.com
 * Text Domain: freesiem-sentinel
 */

if (!defined('ABSPATH')) {
	exit;
}

define('FREESIEM_SENTINEL_VERSION', '1.0.170');
define('FREESIEM_SENTINEL_SLUG', 'freesiem-sentinel');
define('FREESIEM_SENTINEL_SYNCHY_PAGE', 'freesiem-synchy');
define('FREESIEM_SENTINEL_OPTION', 'freesiem_sentinel_settings');
define('FREESIEM_SENTINEL_INSTALL_UUID_OPTION', 'freesiem_sentinel_install_uuid');
define('FREESIEM_SENTINEL_INSTALL_BASE_VERSION_OPTION', 'freesiem_sentinel_install_base_version');
define('FREESIEM_SENTINEL_INSTALL_BASE_LAST_HEARTBEAT_OPTION', 'freesiem_sentinel_install_base_last_heartbeat');
define('FREESIEM_SENTINEL_INSTALL_BASE_LAST_EVENT_OPTION', 'freesiem_sentinel_install_base_last_event');
define('FREESIEM_SENTINEL_SSL_SETTINGS_OPTION', 'freesiem_sentinel_ssl_settings');
define('FREESIEM_SENTINEL_SSL_PREFLIGHT_OPTION', 'freesiem_sentinel_ssl_preflight');
define('FREESIEM_SENTINEL_SSL_DRY_RUN_OPTION', 'freesiem_sentinel_ssl_dry_run');
define('FREESIEM_SENTINEL_SSL_STATE_OPTION', 'freesiem_sentinel_ssl_state');
define('FREESIEM_SENTINEL_SSL_LOGS_OPTION', 'freesiem_sentinel_ssl_logs');
define('FREESIEM_SENTINEL_LOGIN_PROTECTION_OPTION', 'freesiem_sentinel_login_protection');
define('FREESIEM_SENTINEL_LOGIN_PROTECTION_STATE_OPTION', 'freesiem_sentinel_login_protection_state');
define('FREESIEM_SENTINEL_STEALTH_MODE_OPTION', 'freesiem_sentinel_stealth_mode');
define('FREESIEM_SENTINEL_LOG_TABLE_VERSION_OPTION', 'freesiem_sentinel_log_table_version');
define('FREESIEM_SENTINEL_NONCE_ACTION', 'freesiem_sentinel_admin_action');
define('FREESIEM_SENTINEL_BACKEND_URL', 'https://core.freesiem.com');
// Local freeSIEM Core (docker stack on the developer's machine), used instead of
// production when this site runs on a *.ddev.site host. `localhost` would be the
// DDEV web container itself, so the Docker host alias is what actually reaches
// the core stack's nginx (self-signed cert, published on 8443).
define('FREESIEM_SENTINEL_LOCAL_BACKEND_URL', 'https://host.docker.internal:8443');
define('FREESIEM_SENTINEL_PLUGIN_FILE', __FILE__);
define('FREESIEM_SENTINEL_PLUGIN_BASENAME', plugin_basename(__FILE__));
define('FREESIEM_SENTINEL_PLUGIN_DIR', plugin_dir_path(__FILE__));
define('FREESIEM_SENTINEL_PLUGIN_URL', plugin_dir_url(__FILE__));

if (!defined('FREESIEM_SENTINEL_GITHUB_REPOSITORY')) {
	define('FREESIEM_SENTINEL_GITHUB_REPOSITORY', 'https://github.com/ssnanda/freesiem-sentinel');
}

if (!defined('FREESIEM_SENTINEL_GITHUB_BRANCH')) {
	define('FREESIEM_SENTINEL_GITHUB_BRANCH', 'main');
}

if (!defined('FREESIEM_SENTINEL_GITHUB_RELEASE_ASSET')) {
	define('FREESIEM_SENTINEL_GITHUB_RELEASE_ASSET', 'freesiem-sentinel.zip');
}

require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/helpers.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-features.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-api-client.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-cloud-connect-state.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-cloud-connect-signer.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-cloud-connect-client.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-install-base-dial-home.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-inventory.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-pending-tasks.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-tfa-service.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-tfa-auth.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-tfa-remote.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-scanner.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-threat-signatures.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-deep-scanner.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-results.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-file-actions.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-acknowledgements.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-commands.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-cron.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-cron-monitor.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-acme-client.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-updater.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-freesiem-sentinel-s3-client.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-admin.php';
require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-plugin.php';

if (!function_exists('synchy_get_pages')) {
	$active_plugins = (array) get_option('active_plugins', []);
	$network_plugins = is_multisite() ? array_keys((array) get_site_option('active_sitewide_plugins', [])) : [];
	$standalone_synchy_active = in_array('synchy/synchy.php', $active_plugins, true) || in_array('synchy/synchy.php', $network_plugins, true);

	if (!$standalone_synchy_active) {
	require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/synchy/synchy-runtime.php';
	}
}

if (defined('WP_CLI') && WP_CLI) {
	require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/class-restore-command.php';
	WP_CLI::add_command('freesiem restore', 'Freesiem_Restore_Command');
}

register_activation_hook(__FILE__, ['Freesiem_Plugin', 'activate']);
register_deactivation_hook(__FILE__, ['Freesiem_Plugin', 'deactivate']);

Freesiem_Plugin::instance();
