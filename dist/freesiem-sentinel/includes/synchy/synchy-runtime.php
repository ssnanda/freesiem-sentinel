<?php
/**
 * Plugin Name: Backup & Restore
 * Plugin URI: https://github.com/ssnanda/synchy
 * Description: Backup, restore, upload-to-live, and sync tooling bundled with freeSIEM Sentinel.
 * Version: 0.3.34
 * Update URI: https://github.com/ssnanda/synchy
 * Author: sandman
 */

if (!defined('ABSPATH')) {
	exit;
}

if (!defined('SYNCHY_VERSION')) {
	define('SYNCHY_VERSION', defined('FREESIEM_SENTINEL_VERSION') ? FREESIEM_SENTINEL_VERSION : '0.3.34');
}
const SYNCHY_SLUG = 'synchy';
const SYNCHY_EXPORT_OPTIONS = 'synchy_export_options';
const SYNCHY_LAST_EXPORT_OPTION = 'synchy_last_export';
const SYNCHY_EXPORT_HISTORY_OPTION = 'synchy_export_history';
const SYNCHY_EXPORT_JOB_OPTION = 'synchy_export_job';
const SYNCHY_SITE_SYNC_OPTIONS = 'synchy_site_sync_options';
const SYNCHY_SITE_SYNC_JOB_OPTION = 'synchy_site_sync_job';
const SYNCHY_SYNC_LAST_TIME_OPTION = 'syncy_last_sync_time';
const SYNCHY_SYNC_STATUS_OPTION = 'synchy_sync_status';
const SYNCHY_SYNC_JOB_OPTION = 'synchy_sync_job';
const SYNCHY_SYNC_CONNECTION_STATE_OPTION = 'synchy_sync_connection_state';
const SYNCHY_SITE_SYNC_SITE_ID_OPTION = 'synchy_site_sync_site_id';
const SYNCHY_SITE_SYNC_ACTIVE_PROFILE_OPTION = 'synchy_site_sync_active_profile';
const SYNCHY_SITE_ROLE_OPTION = 'synchy_site_role';
const SYNCHY_SITE_ROLE_LOCKED_OPTION = 'synchy_site_role_locked';
const SYNCHY_SYNC_DISABLED_OPTION = 'synchy_sync_disabled';
const SYNCHY_SYNC_RECEIVE_HISTORY_OPTION = 'synchy_sync_receive_history';
const SYNCHY_IMPORT_OPTIONS = 'synchy_import_options';
const SYNCHY_IMPORT_RESULT_OPTION = 'synchy_import_result';
const SYNCHY_NOTICE_PREFIX = 'synchy_admin_notice_';

function synchy_get_display_version(): string
{
	return defined('FREESIEM_SENTINEL_VERSION') ? FREESIEM_SENTINEL_VERSION : SYNCHY_VERSION;
}

if (!defined('SYNCHY_GITHUB_REPOSITORY')) {
	define('SYNCHY_GITHUB_REPOSITORY', 'https://github.com/ssnanda/synchy');
}

if (!defined('SYNCHY_GITHUB_BRANCH')) {
	define('SYNCHY_GITHUB_BRANCH', 'main');
}

if (!defined('SYNCHY_GITHUB_RELEASE_ASSET')) {
	define('SYNCHY_GITHUB_RELEASE_ASSET', 'synchy.zip');
}

function synchy_get_plugin_basename(): string
{
	return plugin_basename(__FILE__);
}

function synchy_get_plugin_slug(): string
{
	return dirname(synchy_get_plugin_basename());
}

function synchy_parse_github_repository(string $value): string
{
	$value = trim(preg_replace('#\.git$#i', '', $value) ?? '');

	if ($value === '') {
		return '';
	}

	if (preg_match('#^https?://github\.com/([^/]+)/([^/]+?)(?:/.*)?$#i', $value, $matches)) {
		return strtolower($matches[1] . '/' . $matches[2]);
	}

	if (preg_match('#^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$#', $value)) {
		return strtolower($value);
	}

	return '';
}

function synchy_get_github_update_config(): array
{
	$repository = synchy_parse_github_repository((string) apply_filters('synchy_github_repository', SYNCHY_GITHUB_REPOSITORY));
	$branch = sanitize_text_field((string) apply_filters('synchy_github_branch', SYNCHY_GITHUB_BRANCH));
	$asset_name = sanitize_file_name((string) apply_filters('synchy_github_release_asset', SYNCHY_GITHUB_RELEASE_ASSET));

	if ($branch === '') {
		$branch = 'main';
	}

	return [
		'enabled' => $repository !== '',
		'repository' => $repository,
		'branch' => $branch,
		'asset_name' => $asset_name,
		'html_url' => $repository !== '' ? 'https://github.com/' . $repository : '',
		'api_url' => $repository !== '' ? 'https://api.github.com/repos/' . $repository . '/releases/latest' : '',
	];
}

function synchy_get_github_release_cache_key(array $config): string
{
	return 'synchy_github_release_' . md5($config['repository'] . '|' . $config['asset_name']);
}

function synchy_find_github_release_asset_url(array $release, string $asset_name): string
{
	$assets = isset($release['assets']) && is_array($release['assets']) ? $release['assets'] : [];

	if ($asset_name !== '') {
		foreach ($assets as $asset) {
			if (!is_array($asset)) {
				continue;
			}

			if ((string) ($asset['name'] ?? '') === $asset_name && !empty($asset['browser_download_url'])) {
				return (string) $asset['browser_download_url'];
			}
		}
	}

	foreach ($assets as $asset) {
		if (!is_array($asset)) {
			continue;
		}

		$name = (string) ($asset['name'] ?? '');

		if (strtolower((string) pathinfo($name, PATHINFO_EXTENSION)) === 'zip' && !empty($asset['browser_download_url'])) {
			return (string) $asset['browser_download_url'];
		}
	}

	return '';
}

function synchy_get_github_release_data(bool $force = false)
{
	$config = synchy_get_github_update_config();

	if (empty($config['enabled'])) {
		return new WP_Error('synchy_github_updates_disabled', __('GitHub updates are not configured for Backup & Restore.', 'synchy'));
	}

	$cache_key = synchy_get_github_release_cache_key($config);

	if (!$force) {
		$cached = get_site_transient($cache_key);

		if (is_array($cached) && !empty($cached['version']) && !empty($cached['package_url'])) {
			return $cached;
		}
	}

	$response = wp_remote_get(
		$config['api_url'],
		[
			'timeout' => 20,
			'headers' => [
				'Accept' => 'application/vnd.github+json',
				'User-Agent' => 'BackupRestore/' . SYNCHY_VERSION . '; ' . wp_parse_url(home_url('/'), PHP_URL_HOST),
			],
		]
	);

	if (is_wp_error($response)) {
		return $response;
	}

	$code = (int) wp_remote_retrieve_response_code($response);
	$body = (string) wp_remote_retrieve_body($response);
	$release = json_decode($body, true);

	if ($code < 200 || $code >= 300 || !is_array($release)) {
		return new WP_Error('synchy_github_release_request_failed', __('Backup & Restore could not read the latest GitHub release metadata.', 'synchy'));
	}

	$version = ltrim((string) ($release['tag_name'] ?? ''), 'vV');
	$package_url = synchy_find_github_release_asset_url($release, (string) $config['asset_name']);

	if ($version === '' || $package_url === '') {
		return new WP_Error('synchy_github_release_invalid', __('Backup & Restore could not find a valid version tag and zip asset in the latest GitHub release.', 'synchy'));
	}

	$data = [
		'version' => $version,
		'package_url' => $package_url,
		'html_url' => (string) ($release['html_url'] ?? $config['html_url']),
		'name' => (string) ($release['name'] ?? 'Backup & Restore'),
		'body' => (string) ($release['body'] ?? ''),
		'published_at' => (string) ($release['published_at'] ?? ''),
		'repository_url' => (string) $config['html_url'],
	];

	set_site_transient($cache_key, $data, 6 * HOUR_IN_SECONDS);

	return $data;
}

function synchy_get_github_release_sections(array $release): array
{
	$repository_url = !empty($release['repository_url']) ? esc_url($release['repository_url']) : '';
	$description = $repository_url === ''
		? '<p>' . esc_html__('Sentinel updates are served from a public GitHub release feed.', 'synchy') . '</p>'
		: '<p>' . sprintf(
			/* translators: %s: GitHub repository URL */
			esc_html__('Sentinel updates are served from %s.', 'synchy'),
			'<a href="' . $repository_url . '" target="_blank" rel="noopener noreferrer">' . esc_html($repository_url) . '</a>'
		) . '</p>';
	$changelog_body = trim((string) ($release['body'] ?? ''));
	$changelog = $changelog_body === ''
		? '<p>' . esc_html__('No changelog was provided in the latest GitHub release.', 'synchy') . '</p>'
		: wpautop(esc_html($changelog_body));

	return [
		'description' => $description,
		'changelog' => $changelog,
	];
}

function synchy_build_github_update_payload(array $release): object
{
	$plugin_file = synchy_get_plugin_basename();
	$slug = synchy_get_plugin_slug();

	return (object) [
		'id' => $release['html_url'] ?? '',
		'slug' => $slug,
		'plugin' => $plugin_file,
		'new_version' => (string) ($release['version'] ?? SYNCHY_VERSION),
		'url' => (string) ($release['html_url'] ?? ''),
		'package' => (string) ($release['package_url'] ?? ''),
		'icons' => [],
		'banners' => [],
		'banners_rtl' => [],
		'tested' => '',
		'requires' => '',
		'requires_php' => '',
	];
}

function synchy_clear_github_update_cache(): void
{
	$config = synchy_get_github_update_config();

	if (!empty($config['enabled'])) {
		delete_site_transient(synchy_get_github_release_cache_key($config));
	}

	delete_site_transient('update_plugins');

	if (function_exists('wp_clean_plugins_cache')) {
		wp_clean_plugins_cache(true);
	}
}

function synchy_refresh_plugin_update_state()
{
	$config = synchy_get_github_update_config();

	if (empty($config['enabled'])) {
		return new WP_Error('synchy_github_updates_disabled', __('GitHub updates are not configured for Backup & Restore.', 'synchy'));
	}

	synchy_clear_github_update_cache();
	$release = synchy_get_github_release_data(true);

	if (is_wp_error($release)) {
		return $release;
	}

	if (function_exists('wp_update_plugins')) {
		wp_update_plugins();
	}

	return [
		'release' => $release,
		'update_available' => version_compare((string) ($release['version'] ?? SYNCHY_VERSION), SYNCHY_VERSION, '>'),
	];
}

function synchy_get_plugin_upgrade_url(): string
{
	return add_query_arg(
		[
			'action' => 'upgrade-plugin',
			'plugin' => synchy_get_plugin_basename(),
			'_wpnonce' => wp_create_nonce('upgrade-plugin_' . synchy_get_plugin_basename()),
		],
		self_admin_url('update.php')
	);
}

function synchy_get_check_updates_url(string $redirect_to = ''): string
{
	$url = add_query_arg(
		[
			'action' => 'synchy_check_updates',
		],
		admin_url('admin-post.php')
	);

	if ($redirect_to !== '') {
		$url = add_query_arg('redirect_to', $redirect_to, $url);
	}

	return wp_nonce_url(
		$url,
		'synchy_check_updates'
	);
}

add_filter('pre_set_site_transient_update_plugins', function ($transient) {
	if (!is_object($transient)) {
		$transient = new stdClass();
	}

	$config = synchy_get_github_update_config();

	if (empty($config['enabled'])) {
		return $transient;
	}

	$release = synchy_get_github_release_data();

	if (is_wp_error($release)) {
		return $transient;
	}

	$plugin_file = synchy_get_plugin_basename();
	$payload = synchy_build_github_update_payload($release);

	if (version_compare((string) $release['version'], SYNCHY_VERSION, '>')) {
		if (!isset($transient->response) || !is_array($transient->response)) {
			$transient->response = [];
		}

		$transient->response[$plugin_file] = $payload;
		return $transient;
	}

	if (!isset($transient->no_update) || !is_array($transient->no_update)) {
		$transient->no_update = [];
	}

	$transient->no_update[$plugin_file] = $payload;

	return $transient;
});

add_filter('plugins_api', function ($result, string $action, $args) {
	if ($action !== 'plugin_information' || !is_object($args) || (($args->slug ?? '') !== synchy_get_plugin_slug())) {
		return $result;
	}

	$config = synchy_get_github_update_config();

	if (empty($config['enabled'])) {
		return $result;
	}

	$release = synchy_get_github_release_data();

	if (is_wp_error($release)) {
		return $result;
	}

	$sections = synchy_get_github_release_sections($release);

	return (object) [
		'name' => 'Backup & Restore',
		'slug' => synchy_get_plugin_slug(),
		'version' => (string) ($release['version'] ?? SYNCHY_VERSION),
		'author' => '<a href="https://github.com/' . esc_attr(str_replace('https://github.com/', '', (string) ($release['repository_url'] ?? ''))) . '">freeSIEM Sentinel</a>',
		'author_profile' => (string) ($release['repository_url'] ?? ''),
		'homepage' => (string) ($release['html_url'] ?? $release['repository_url'] ?? ''),
		'download_link' => (string) ($release['package_url'] ?? ''),
		'last_updated' => (string) ($release['published_at'] ?? ''),
		'sections' => $sections,
		'banners' => [],
	];
}, 20, 3);

add_action('upgrader_process_complete', function ($upgrader, array $hook_extra): void {
	if (($hook_extra['type'] ?? '') !== 'plugin' || empty($hook_extra['plugins']) || !is_array($hook_extra['plugins'])) {
		return;
	}

	if (!in_array(synchy_get_plugin_basename(), $hook_extra['plugins'], true)) {
		return;
	}

	$config = synchy_get_github_update_config();

	if (empty($config['enabled'])) {
		return;
	}

	delete_site_transient(synchy_get_github_release_cache_key($config));
	delete_site_transient('update_plugins');
}, 10, 2);

add_filter('plugin_action_links_' . plugin_basename(__FILE__), function (array $actions): array {
	$links = [
		'check_updates' => '<a href="' . esc_url(synchy_get_check_updates_url(self_admin_url('plugins.php'))) . '">' . esc_html__('Check for Updates', 'synchy') . '</a>',
		'about' => '<a href="' . esc_url(admin_url('admin.php?page=synchy-settings')) . '">' . esc_html__('About', 'synchy') . '</a>',
	];

	return array_merge($links, $actions);
});

add_action('admin_post_synchy_check_updates', function (): void {
	if (!current_user_can('manage_options')) {
		wp_die(esc_html__('You are not allowed to check Sentinel updates.', 'synchy'));
	}

	check_admin_referer('synchy_check_updates');

	$redirect_to = isset($_GET['redirect_to']) ? wp_unslash((string) $_GET['redirect_to']) : '';
	$redirect_to = wp_validate_redirect($redirect_to, admin_url('admin.php?page=synchy-settings'));

	$result = synchy_refresh_plugin_update_state();

	if (is_wp_error($result)) {
		synchy_set_notice('error', $result->get_error_message());
		wp_safe_redirect($redirect_to);
		exit;
	}

	$release = is_array($result['release'] ?? null) ? $result['release'] : [];
	$latest_version = (string) ($release['version'] ?? '');

	if (!empty($result['update_available']) && $latest_version !== '') {
		synchy_set_notice(
			'success',
			sprintf(
				/* translators: %s: latest release version */
				__('Sentinel found a newer GitHub release: v%s. You can update from Plugins or the About page.', 'synchy'),
				$latest_version
			)
		);
	} elseif ($latest_version !== '') {
		synchy_set_notice(
			'success',
			sprintf(
				/* translators: %s: current plugin version */
				__('Sentinel is already on the latest GitHub release (v%s).', 'synchy'),
				SYNCHY_VERSION
			)
		);
	} else {
		synchy_set_notice('success', __('Sentinel checked GitHub successfully, but the latest release version could not be determined.', 'synchy'));
	}

	wp_safe_redirect($redirect_to);
	exit;
});

function synchy_get_pages(): array
{
	return [
		[
			'slug' => 'synchy-site-sync',
			'title' => __('Sync', 'synchy'),
			'menu_title' => __('Sync', 'synchy'),
			'headline' => __('Sync', 'synchy'),
			'description' => __('Sync only changed files and selected database deltas after the first baseline.', 'synchy'),
		],
		[
			'slug' => SYNCHY_SLUG,
			'title' => __('Overview', 'synchy'),
			'menu_title' => __('Overview', 'synchy'),
			'headline' => __('Export & Import', 'synchy'),
			'description' => __('WordPress backup, restore, and sync tools bundled with freeSIEM Sentinel.', 'synchy'),
		],
		[
			'slug' => 'synchy-export',
			'title' => __('Export & Import', 'synchy'),
			'menu_title' => __('Export & Import', 'synchy'),
			'headline' => __('Export & Import', 'synchy'),
			'description' => '',
		],
		[
			'slug' => 'synchy-scheduled-backups',
			'title' => __('Schedule', 'synchy'),
			'menu_title' => __('Schedule', 'synchy'),
			'headline' => __('Schedule', 'synchy'),
			'description' => __('Automate recurring backups with retention and destination controls.', 'synchy'),
		],
	];
}

function synchy_get_default_output_directory(): string
{
	return 'wp-content/uploads/synchy-backups/';
}

function synchy_get_default_package_name(): string
{
	$host = (string) wp_parse_url(home_url('/'), PHP_URL_HOST);

	if ($host === '') {
		$host = 'site';
	}

	$host = strtolower(preg_replace('/[^a-z0-9]+/i', '-', $host) ?: 'site');
	$host = trim($host, '-');

	if ($host === '') {
		$host = 'site';
	}

	return 'synchy-' . $host . '-' . wp_date('Ymd-His');
}

function synchy_strip_package_timestamp(string $value): string
{
	return (string) preg_replace('/([-_. ]+\d{8}-\d{6})+$/', '', trim($value));
}

/**
 * The name an export gets when it runs: the chosen base name plus the current site date and time,
 * so a saved name never carries an old date and exports never overwrite each other.
 */
function synchy_get_stamped_package_name(string $value): string
{
	$base = synchy_strip_package_timestamp($value);

	return $base === ''
		? synchy_get_default_package_name()
		: synchy_strip_package_timestamp(synchy_sanitize_package_name($base)) . '-' . wp_date('Ymd-His');
}

function synchy_get_export_defaults(): array
{
	return [
		'package_mode' => 'full_export',
		'output_directory' => synchy_get_default_output_directory(),
		'package_name' => '',
		'exclude_api_keys' => 1,
		'exclude_vcs' => 1,
		'exclude_local_dev' => 1,
		'exclude_os_junk' => 1,
		'exclude_cache_temp' => 1,
		'exclude_existing_backups' => 1,
		'exclude_dev_artifacts' => 1,
		'exclude_ajcore_runtime' => 1,
		'skip_database' => 0,
		'custom_excludes' => '',
		'notify_email_enabled' => 0,
		'notify_email_address' => '',
	];
}

function synchy_normalize_relative_path(string $path): string
{
	$path = wp_normalize_path($path);
	$path = trim($path);
	$path = preg_replace('#/+#', '/', $path);

	return trim((string) $path, '/');
}

function synchy_sanitize_package_name(string $value): string
{
	$value = sanitize_text_field($value);
	$value = preg_replace('/\.(zip|php|json)$/i', '', $value);
	$value = preg_replace('/[^A-Za-z0-9._ -]+/', '-', $value);
	$value = trim((string) $value);
	$value = preg_replace('/\s+/', '-', $value);
	$value = preg_replace('/-+/', '-', (string) $value);
	$value = trim((string) $value, '-_.');

	if ($value === '') {
		$value = synchy_get_default_package_name();
	}

	return strtolower($value);
}

function synchy_sanitize_output_directory(string $value): string
{
	$value = sanitize_text_field($value);
	$value = str_replace('\\', '/', $value);
	$value = trim($value);

	if ($value === '') {
		$value = synchy_get_default_output_directory();
	}

	$is_absolute = (bool) preg_match('#^([A-Za-z]:)?/#', $value);
	$value = preg_replace('#/+#', '/', $value);

	if ($is_absolute) {
		return untrailingslashit($value) . '/';
	}

	$value = ltrim($value, '/');

	return trailingslashit(synchy_normalize_relative_path($value));
}

function synchy_sanitize_export_options($value): array
{
	$value = is_array($value) ? $value : [];
	$defaults = synchy_get_export_defaults();
	$sanitized = [];

	foreach ($defaults as $key => $default) {
		if ($key === 'package_mode') {
			$sanitized[$key] = 'full_export';
			continue;
		}

		if ($key === 'output_directory') {
			$raw = isset($value[$key]) ? (string) $value[$key] : '';
			$sanitized[$key] = synchy_sanitize_output_directory($raw);
			continue;
		}

		if ($key === 'package_name') {
			$raw = isset($value[$key]) ? (string) $value[$key] : '';
			// Only the base name is stored; the date is added when the export runs.
			$raw = synchy_strip_package_timestamp(sanitize_text_field($raw));
			$sanitized[$key] = $raw === synchy_strip_package_timestamp(synchy_get_default_package_name()) ? '' : $raw;
			continue;
		}

		if ($key === 'custom_excludes') {
			$raw = isset($value[$key]) ? (string) $value[$key] : '';
			$lines = preg_split('/\r\n|\r|\n/', $raw) ?: [];
			$lines = array_map('trim', $lines);
			$lines = array_filter($lines, static fn(string $line): bool => $line !== '');
			$sanitized[$key] = implode("\n", $lines);
			continue;
		}

		if ($key === 'notify_email_address') {
			$raw = isset($value[$key]) ? sanitize_email((string) $value[$key]) : '';
			$sanitized[$key] = is_email($raw) ? $raw : '';
			continue;
		}

		$sanitized[$key] = empty($value[$key]) ? 0 : 1;
	}

	return $sanitized;
}

function synchy_get_export_options(): array
{
	$saved = get_option(SYNCHY_EXPORT_OPTIONS, []);

	if (!is_array($saved)) {
		$saved = [];
	}

	$options = wp_parse_args($saved, synchy_get_export_defaults());
	$options = synchy_sanitize_export_options($options);

	return $options;
}

function synchy_get_site_sync_defaults(): array
{
	$defaults = [
		'destination_url' => '',
		'destination_username' => '',
		'destination_application_password' => '',
		'verify_ssl' => 1,
	];

	foreach (synchy_get_sync_scope_definitions() as $scope) {
		$defaults[(string) $scope['option_key']] = (string) ($scope['group'] ?? '') === 'database' ? 0 : 1;
	}

	return $defaults;
}

/**
 * Sync supports two saved destination profiles ("a" and "b") that share the
 * same source site. Only one profile is active at a time; switching profiles
 * swaps which destination URL/credentials/job history Sync reads and writes.
 */
function synchy_get_site_sync_profile_ids(): array
{
	return ['a', 'b'];
}

function synchy_get_site_sync_profile_short_label(string $profile_id): string
{
	return strtoupper($profile_id) ?: '?';
}

/**
 * The active profile is normally read from a persisted option, but background
 * full-Sync workers (wp_schedule_single_event / async admin-ajax pings) run in
 * their own request and must stay pinned to the profile the job was started
 * against, even if the user switches the active profile in the meantime. This
 * request-local override lets that worker path force a specific profile
 * without touching the persisted "currently active in the UI" value.
 */
function synchy_get_site_sync_profile_context(): ?string
{
	return isset($GLOBALS['synchy_site_sync_profile_context']) ? (string) $GLOBALS['synchy_site_sync_profile_context'] : null;
}

function synchy_set_site_sync_profile_context(string $profile_id): void
{
	$GLOBALS['synchy_site_sync_profile_context'] = in_array($profile_id, synchy_get_site_sync_profile_ids(), true) ? $profile_id : 'a';
}

function synchy_get_active_site_sync_profile_id(): string
{
	$context = synchy_get_site_sync_profile_context();

	if ($context !== null) {
		return $context;
	}

	$profile_id = (string) get_option(SYNCHY_SITE_SYNC_ACTIVE_PROFILE_OPTION, 'a');

	return in_array($profile_id, synchy_get_site_sync_profile_ids(), true) ? $profile_id : 'a';
}

function synchy_set_active_site_sync_profile_id(string $profile_id): void
{
	if (!in_array($profile_id, synchy_get_site_sync_profile_ids(), true)) {
		$profile_id = 'a';
	}

	update_option(SYNCHY_SITE_SYNC_ACTIVE_PROFILE_OPTION, $profile_id, false);
}

/**
 * Profile "a" keeps using the original option names so existing single-site
 * installs need no migration. Profile "b" (and beyond) get a suffixed option
 * name so each profile keeps fully independent destination settings, job
 * state, connection status, and Sync history.
 */
function synchy_site_sync_option_key(string $base, string $profile_id = ''): string
{
	if ($profile_id === '') {
		$profile_id = synchy_get_active_site_sync_profile_id();
	}

	return $profile_id === 'a' ? $base : $base . '_' . $profile_id;
}

/**
 * The site's own declared role (Live/QA/Development) -- not tied to any one destination profile,
 * this is about what this WordPress install itself is, so it's stored as a single site-wide value
 * rather than going through synchy_site_sync_option_key().
 */
function synchy_get_site_role_labels(): array
{
	return [
		'' => __('Not set', 'synchy'),
		'live' => __('Live / Production', 'synchy'),
		'qa' => __('QA / Staging', 'synchy'),
		'dev' => __('Development', 'synchy'),
	];
}

function synchy_get_site_role(): string
{
	$role = (string) get_option(SYNCHY_SITE_ROLE_OPTION, '');

	return array_key_exists($role, synchy_get_site_role_labels()) ? $role : '';
}

function synchy_is_live_site_role(): bool
{
	return synchy_get_site_role() === 'live';
}

function synchy_is_site_role_locked(): bool
{
	return (bool) get_option(SYNCHY_SITE_ROLE_LOCKED_OPTION, false);
}

/**
 * A real block, not a UI hint: when on, this site refuses every incoming Sync/self-update
 * request at the REST layer, regardless of who's authenticated or what they're sending. Distinct
 * from Site Role, which only affects what this site's own page shows -- this is meant for "I
 * need Live completely safe from any dev site pushing to it right now," independent of role.
 */
function synchy_is_sync_disabled(): bool
{
	return (bool) get_option(SYNCHY_SYNC_DISABLED_OPTION, false);
}

/**
 * Sets this site's own role automatically (never asked for by a human here) -- used when a
 * successful Test + Update + Preview implies what each side of the connection is. Never touches
 * a site that has ever had its role explicitly saved locally; that's what "locked" means, and it
 * exists so an automatic guess can never quietly override a deliberate local choice.
 */
function synchy_maybe_auto_set_site_role(string $role): bool
{
	if (synchy_is_site_role_locked() || !array_key_exists($role, synchy_get_site_role_labels()) || $role === '') {
		return false;
	}

	update_option(SYNCHY_SITE_ROLE_OPTION, $role, true);

	return true;
}

/**
 * Audit trail of Syncs this site has received -- what came in, when, and from where -- kept
 * mainly for sites marked Live, where the normal "push from here" controls are hidden entirely
 * and this history is the only visibility into what's landed on the site.
 */
function synchy_record_sync_receive_history_entry(array $entry): void
{
	$history = synchy_get_sync_receive_history();
	array_unshift($history, array_merge($entry, ['at' => gmdate('c')]));
	update_option(SYNCHY_SYNC_RECEIVE_HISTORY_OPTION, array_slice($history, 0, 50), false);
}

function synchy_get_sync_receive_history(): array
{
	$history = get_option(SYNCHY_SYNC_RECEIVE_HISTORY_OPTION, []);

	return is_array($history) ? array_values(array_filter($history, 'is_array')) : [];
}

function synchy_get_site_sync_profile_option_bases(): array
{
	return [
		SYNCHY_SITE_SYNC_OPTIONS,
		SYNCHY_SITE_SYNC_JOB_OPTION,
		SYNCHY_SYNC_LAST_TIME_OPTION,
		SYNCHY_SYNC_STATUS_OPTION,
		SYNCHY_SYNC_JOB_OPTION,
		SYNCHY_SYNC_CONNECTION_STATE_OPTION,
		SYNCHY_SITE_SYNC_SITE_ID_OPTION,
	];
}

/**
 * Option name prefixes owned by AJ Core / AJ Forms / AJ Ops runtime: credentials, secrets, cursors,
 * drafts and per-site state. Default-deny: an option with one of these prefixes never syncs unless it
 * is explicitly listed as syncable. (Before this, only a hand-kept list of 13 names was protected, so
 * ~17 more -- JWT secret, phone-API client secrets, encryption key, e-sign drafts, Gmail/Zoho intake
 * state -- were overwritten by whatever the source held.) AJ Core can extend either list through the
 * filters below instead of Synchy keeping a parallel list.
 */
function synchy_get_ajcore_owned_option_prefixes(): array
{
	return array_values(array_unique(array_map('strval', (array) apply_filters('synchy_ajcore_owned_option_prefixes', ['ajcore_', 'ajforms_', 'ajops_']))));
}

function synchy_get_ajcore_syncable_option_names(): array
{
	// Shop layout arranged on the dev copy and pushed to production. Keyed by Stripe price ID
	// (same Stripe account on both sites) and by page ID (pages travel with their raw IDs):
	// - ajcore_public_product_display_settings: which products show publicly, their order, shortcode builder.
	// - ajcore_product_catalog: categories, product->category assignment, product->page links, listing page, UI.
	// These public-catalog options hold no credentials or customer/per-site runtime records.
	return array_values(array_unique(array_map('strval', (array) apply_filters('synchy_ajcore_syncable_option_names', [
		// Public product-page content is authored against Stripe on the dev site, then rendered
		// from this normalized snapshot. Push it with the catalog so the destination receives
		// the same descriptions, metadata, features, and rewritten Media Library image URLs.
		// Stripe credentials and all customer/transaction tables remain destination-owned.
		'ajforms_stripe_products_cache',
		'ajcore_public_product_display_settings',
		'ajcore_product_catalog',
	]))));
}

function synchy_is_ajcore_owned_option(string $option_name): bool
{
	if (in_array($option_name, synchy_get_ajcore_syncable_option_names(), true)) {
		return false;
	}

	foreach (synchy_get_ajcore_owned_option_prefixes() as $prefix) {
		if ($prefix !== '' && str_starts_with($option_name, $prefix)) {
			return true;
		}
	}

	return false;
}

function synchy_get_ajcore_protected_option_names(): array
{
	return array_values(array_unique(array_merge(synchy_get_ajcore_static_protected_option_names(), array_map('strval', (array) apply_filters('synchy_ajcore_protected_option_names', [])))));
}

function synchy_get_ajcore_static_protected_option_names(): array
{
	// AJ Core rebuilds portal runtime data from live Stripe and the shared DB.
	// Sentinel keeps live site identity, shared DB settings, mappings,
	// leads, tasks, files, event logs, and sync history must stay local.
	return [
		'ajforms_settings',
		'ajcore_shared_db_settings',
		'ajcore_site_uuid',
		'ajcore_portal_sync_settings',
		'ajcore_customer_portal_page_id',
		'ajcore_customer_portal_page_created',
		'ajcore_customer_portal_menu_items',
		'ajcore_public_product_dependencies',
		'ajforms_asana_reference_cache',
		'ajforms_developer_updates_enabled',
		'ajforms_last_portal_db_error',
		// Storage endpoint, credentials and bucket differ per site (local: ncllc.ddev.site, live: ncllcagents).
		'ajcore_storage_settings',
	];
}

function synchy_get_ajcore_protected_table_suffixes(): array
{
	return array_values(array_unique(array_merge(synchy_get_ajcore_static_protected_table_suffixes(), array_map('strval', (array) apply_filters('synchy_ajcore_protected_table_suffixes', [])))));
}

function synchy_get_ajcore_static_protected_table_suffixes(): array
{
	return [
		'aj_portal_stripe_customers',
		'aj_portal_stripe_products',
		'aj_portal_product_catalog',
		'aj_portal_stripe_subscriptions',
		'aj_portal_stripe_transactions',
		'aj_portal_ledger',
		'aj_portal_service_snapshots',
		'aj_portal_service_states',
		'aj_portal_customer_states',
		'aj_portal_tasks',
		'aj_portal_task_statuses',
		'aj_portal_task_comments',
		'aj_portal_sync_logs',
		'aj_portal_sync_log_items',
		'aj_portal_service_requests',
		'aj_portal_service_request_history',
		'aj_portal_event_log',
		'aj_portal_stripe_events',
		'aj_auth_user_mappings',
		'aj_portal_files',
		'aj_portal_file_users',
		'aj_portal_file_tags',
		'aj_storage_objects',
		'aj_forms_leads',
		// Not AJCore, but caught by this same filter (it's the only gate the Forms scope's table
		// list runs through): WP Formy and Fluent Forms submission/log/analytics data. The Forms
		// scope should carry form *definitions* between sites, never real visitor submissions.
		'formy_leads',
		'formy_lead_notes',
		'fluentform_entry_details',
		'fluentform_submissions',
		'fluentform_submission_meta',
		'fluentform_logs',
		'fluentform_form_analytics',
		'aj_forms_lead_notes',
		// Pipeline (Gmail/Zoho intake): per-site queue and the shared settings row hold OAuth Client IDs,
		// tokens and mailbox config. Syncing them overwrites each site's own registered Google client.
		'aj_gmail_intake_log',
		'aj_shared_settings',
	];
}

function synchy_is_ajcore_protected_table(string $table): bool
{
	global $wpdb;

	$table = trim($table, '` ');

	if ($table === '') {
		return false;
	}

	$prefix = isset($wpdb->prefix) ? (string) $wpdb->prefix : '';

	foreach (synchy_get_ajcore_protected_table_suffixes() as $suffix) {
		if ($table === $suffix || str_ends_with($table, '_' . $suffix) || ($prefix !== '' && $table === $prefix . $suffix)) {
			return true;
		}
	}

	return false;
}

function synchy_is_ajcore_code_path(string $archive_path): bool
{
	$archive_path = ltrim(wp_normalize_path($archive_path), '/');

	if ($archive_path === 'plugins/ajcore/ajcore.php') {
		return true;
	}

	foreach (['admin', 'includes', 'modules', 'languages', 'assets'] as $directory) {
		if (str_starts_with($archive_path, 'plugins/ajcore/' . $directory . '/')) {
			return true;
		}
	}

	return false;
}

function synchy_is_production_like_destination(array $options): bool
{
	$host = strtolower((string) wp_parse_url((string) ($options['destination_url'] ?? ''), PHP_URL_HOST));

	if ($host === '') {
		return false;
	}

	if (in_array($host, ['localhost', '127.0.0.1', '::1'], true)) {
		return false;
	}

	if (str_ends_with($host, '.local') || str_ends_with($host, '.test') || str_ends_with($host, '.localhost')) {
		return false;
	}

	return true;
}

function synchy_has_selected_database_sync_scope(array $options): bool
{
	return synchy_get_selected_sync_scope_ids($options, 'database') !== [];
}

function synchy_has_explicit_database_sync_confirmation(array $source): bool
{
	return !empty($source['synchy_sync_confirm_db']);
}

function synchy_get_sync_scope_definitions(): array
{
	return [
		'files_plugins' => [
			'option_key' => 'sync_scope_files_plugins',
			'type' => 'file',
			'group' => 'files',
			'label' => __('Plugins', 'synchy'),
			'description' => __('Everything inside wp-content/plugins except Sentinel itself. Use Update Live Sentinel for Sentinel updates.', 'synchy'),
		],
		'files_themes' => [
			'option_key' => 'sync_scope_files_themes',
			'type' => 'file',
			'group' => 'files',
			'label' => __('Themes', 'synchy'),
			'description' => __('Everything inside wp-content/themes. Extra inactive destination themes are removed during Sync.', 'synchy'),
		],
		'files_uploads' => [
			'option_key' => 'sync_scope_files_uploads',
			'type' => 'file',
			'group' => 'files',
			'label' => __('Uploads', 'synchy'),
			'description' => __('Everything inside wp-content/uploads.', 'synchy'),
		],
		'files_mu_plugins' => [
			'option_key' => 'sync_scope_files_mu_plugins',
			'type' => 'file',
			'group' => 'files',
			'label' => __('MU Plugins', 'synchy'),
			'description' => __('Everything inside wp-content/mu-plugins.', 'synchy'),
		],
		'db_content' => [
			'option_key' => 'sync_scope_db_content',
			'type' => 'db',
			'group' => 'database',
			'label' => __('Posts & Post Meta', 'synchy'),
			'description' => __('Posts, pages, CPTs, and related postmeta rows.', 'synchy'),
		],
		'db_options' => [
			'option_key' => 'sync_scope_db_options',
			'type' => 'db',
			'group' => 'database',
			'label' => __('Options', 'synchy'),
			'description' => __('Selected WordPress options, excluding Backup & Restore and transient data.', 'synchy'),
		],
		'db_taxonomies' => [
			'option_key' => 'sync_scope_db_taxonomies',
			'type' => 'db',
			'group' => 'database',
			'label' => __('Terms & Taxonomies', 'synchy'),
			'description' => __('Terms, taxonomies, and term relationships.', 'synchy'),
		],
		'db_wp_formy' => [
			'option_key' => 'sync_scope_db_wp_formy',
			'type' => 'db',
			'group' => 'database',
			'label' => __('Forms', 'synchy'),
			'description' => __('AJ Core forms, WP Formy, and Fluent Forms custom database tables. Client portal tables are intentionally excluded; the public Stripe product snapshot travels with Options.', 'synchy'),
		],
	];
}

function synchy_get_sync_scope_groups(): array
{
	$definitions = synchy_get_sync_scope_definitions();

	return [
		'files' => [
			'label' => __('Files', 'synchy'),
			'scopes' => array_filter(
				$definitions,
				static fn(array $scope): bool => (string) ($scope['group'] ?? '') === 'files'
			),
		],
		'database' => [
			'label' => __('Database', 'synchy'),
			'scopes' => array_filter(
				$definitions,
				static fn(array $scope): bool => (string) ($scope['group'] ?? '') === 'database'
			),
		],
	];
}

/**
 * Plain-language "what does Sync actually do" content for the admin, not the internal
 * scope/table names -- and built fresh from what's actually installed and actually turned
 * on right now, not a fixed description that can drift out of sync with reality.
 */
function synchy_build_sync_scope_help_sections(array $options): array
{
	$selected = synchy_get_selected_sync_scope_ids($options);
	$has = static fn(string $scope_id): bool => in_array($scope_id, $selected, true);

	if (!function_exists('get_plugins')) {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
	}

	$installed_plugins = get_plugins();
	$installed_themes = wp_get_themes();
	$active_theme = wp_get_theme();

	$has_ajcore = array_key_exists('ajcore/ajcore.php', $installed_plugins);
	$has_site_kit = array_key_exists('google-site-kit/google-site-kit.php', $installed_plugins);
	$has_formy_or_fluentforms = array_filter(
		synchy_get_wp_formy_sync_tables(),
		static fn(string $table): bool => !str_contains($table, 'aj_forms_')
	) !== [];

	$syncs = [];
	$never_syncs = [
		__('User accounts, logins, and passwords', 'synchy'),
		__('Comments', 'synchy'),
		__("This site's own web address (each site keeps its own)", 'synchy'),
		__("Backup & Restore's own plugin files (updated separately, via Update Live Sentinel)", 'synchy'),
	];

	if ($has('files_plugins') || $has('files_themes') || $has('files_uploads') || $has('files_mu_plugins')) {
		$file_kinds = array_filter([
			$has('files_plugins') ? __('plugins', 'synchy') : '',
			$has('files_themes') ? __('themes', 'synchy') : '',
			$has('files_uploads') ? __('media/uploads', 'synchy') : '',
			$has('files_mu_plugins') ? __('must-use plugins', 'synchy') : '',
		]);
		$syncs[] = sprintf(
			/* translators: %s: comma-separated list of file kinds */
			__('Files for: %s — including removing files you delete locally', 'synchy'),
			implode(', ', $file_kinds)
		);
	}

	if ($has('db_content')) {
		$syncs[] = __('Pages, posts, and any custom content — matches your dev site exactly, including deleting anything you delete locally', 'synchy');
	}

	if ($has('db_options')) {
		$syncs[] = __('Site settings — active theme, colors/branding, homepage, widgets', 'synchy');
	}

	if ($has('db_taxonomies')) {
		$syncs[] = __('Categories, tags, and (together with Site settings and Content) Menus', 'synchy');
	}

	if ($has('db_wp_formy')) {
		$syncs[] = __('The forms themselves (fields, layout, embed tags) for your form plugins — not the entries people submit', 'synchy');
	} else {
		$never_syncs[] = __('Forms (Forms is currently turned off — form changes will not reach the live site)', 'synchy');
	}

	foreach (['files_plugins', 'files_themes', 'files_uploads', 'files_mu_plugins', 'db_content', 'db_options', 'db_taxonomies'] as $off_scope_id) {
		if (!$has($off_scope_id)) {
			$definition = synchy_get_sync_scope_definitions()[$off_scope_id] ?? [];
			$never_syncs[] = sprintf(
				/* translators: %s: scope label */
				__('%s (currently turned off)', 'synchy'),
				(string) ($definition['label'] ?? $off_scope_id)
			);
		}
	}

	if ($has_ajcore) {
		if ($has('db_options')) {
			$syncs[] = __('AJ Core public product details and image references (the Uploads scope carries the image files)', 'synchy');
		}
		$never_syncs[] = __('AJ Core: customer leads/form submissions, client portal records, Stripe credentials, transactions, and connection settings (Live Chat, API keys)', 'synchy');
	}

	if ($has_formy_or_fluentforms) {
		$never_syncs[] = __('WP Formy / Fluent Forms: real visitor submissions never sync, only the forms themselves', 'synchy');
	}

	if ($has_site_kit) {
		$never_syncs[] = __('Google Site Kit is installed but not specially protected yet — its settings will sync like any normal plugin setting unless protection is added', 'synchy');
	}

	$theme_names = array_values(array_map(
		static fn($theme): string => (string) $theme->get('Name'),
		$installed_themes
	));

	return [
		'syncs' => $syncs,
		'neverSyncs' => $never_syncs,
		'activeTheme' => (string) $active_theme->get('Name'),
		'installedThemes' => $theme_names,
		'installedPluginCount' => count($installed_plugins),
	];
}

function synchy_get_sync_top_level_entries(string $path, array $excluded = []): array
{
	if ($path === '' || !is_dir($path)) {
		return [];
	}

	$items = scandir($path);

	if (!is_array($items)) {
		return [];
	}

	$excluded_lookup = array_fill_keys($excluded, true);
	$entries = [];

	foreach ($items as $item) {
		if ($item === '.' || $item === '..') {
			continue;
		}

		if (isset($excluded_lookup[$item])) {
			continue;
		}

		$entries[] = (string) $item;
	}

	natcasesort($entries);

	return array_values($entries);
}

function synchy_get_sync_top_level_directories(string $path, array $excluded = []): array
{
	if ($path === '' || !is_dir($path)) {
		return [];
	}

	$items = scandir($path);

	if (!is_array($items)) {
		return [];
	}

	$excluded_lookup = array_fill_keys($excluded, true);
	$entries = [];

	foreach ($items as $item) {
		if ($item === '.' || $item === '..' || isset($excluded_lookup[$item])) {
			continue;
		}

		if (is_dir(trailingslashit($path) . $item)) {
			$entries[] = (string) $item;
		}
	}

	natcasesort($entries);

	return array_values($entries);
}

function synchy_get_sync_scope_tracked_items(string $scope_id): array
{
	global $wpdb;

	return match ($scope_id) {
		'files_plugins' => array_map(
			static fn(string $entry): string => 'wp-content/plugins/' . $entry,
			synchy_get_sync_top_level_entries(WP_PLUGIN_DIR)
		),
		'files_themes' => array_map(
			static fn(string $slug): string => 'wp-content/themes/' . $slug,
			synchy_get_sync_top_level_directories(WP_CONTENT_DIR . '/themes')
		) ?: [__('No theme directories detected.', 'synchy')],
		'files_uploads' => array_merge(
			['wp-content/uploads/**'],
			array_map(
				static fn(string $entry): string => 'wp-content/uploads/' . $entry,
				synchy_get_sync_top_level_entries(
					wp_get_upload_dir()['basedir'] ?? '',
					['synchy-backups', 'synchy-site-sync', 'synchy-sync', 'synchy-import']
				)
			)
		),
		'files_mu_plugins' => array_map(
			static fn(string $entry): string => 'wp-content/mu-plugins/' . $entry,
			synchy_get_sync_top_level_entries(WP_CONTENT_DIR . '/mu-plugins')
		) ?: [__('No must-use plugins detected.', 'synchy')],
		'db_content' => [
			$wpdb->posts,
			$wpdb->postmeta,
		],
		'db_options' => [
			$wpdb->options . ' (' . __('excluding transients and Backup & Restore state', 'synchy') . ')',
		],
		'db_taxonomies' => [
			$wpdb->terms,
			$wpdb->term_taxonomy,
			$wpdb->term_relationships,
		],
		'db_wp_formy' => array_map(
			static fn(string $table): string => $table,
			synchy_get_wp_formy_sync_tables()
		),
		default => [],
	};
}

function synchy_get_selected_sync_scope_ids(array $options, string $group = ''): array
{
	$selected = [];

	foreach (synchy_get_sync_scope_definitions() as $scope_id => $scope) {
		if ($group !== '' && (string) ($scope['group'] ?? '') !== $group) {
			continue;
		}

		if (!empty($options[(string) $scope['option_key']])) {
			$selected[] = (string) $scope_id;
		}
	}

	return $selected;
}

function synchy_get_sync_scope_labels(array $scope_ids): array
{
	$definitions = synchy_get_sync_scope_definitions();
	$labels = [];

	foreach ($scope_ids as $scope_id) {
		if (!isset($definitions[$scope_id])) {
			continue;
		}

		$labels[] = (string) $definitions[$scope_id]['label'];
	}

	return $labels;
}

function synchy_get_sync_scope_status(array $options, ?array $state = null): array
{
	$state = is_array($state) ? $state : synchy_get_sync_state();
	$scope_sync_times = isset($state['scope_sync_times']) && is_array($state['scope_sync_times']) ? $state['scope_sync_times'] : [];
	$selected_scope_ids = synchy_get_selected_sync_scope_ids($options);
	$pending_baseline_scope_ids = [];

	foreach ($selected_scope_ids as $scope_id) {
		if (max(0, (int) ($scope_sync_times[$scope_id] ?? 0)) <= 0) {
			$pending_baseline_scope_ids[] = $scope_id;
		}
	}

	return [
		'selectedScopeIds' => $selected_scope_ids,
		'selectedScopeLabels' => synchy_get_sync_scope_labels($selected_scope_ids),
		'pendingBaselineScopeIds' => $pending_baseline_scope_ids,
		'pendingBaselineLabels' => synchy_get_sync_scope_labels($pending_baseline_scope_ids),
		'hasPendingBaseline' => $pending_baseline_scope_ids !== [],
		'hasSelection' => $selected_scope_ids !== [],
	];
}

function synchy_sanitize_site_sync_url(string $value): string
{
	$value = trim($value);

	if ($value === '') {
		return '';
	}

	$value = esc_url_raw($value, ['http', 'https']);

	return $value === '' ? '' : untrailingslashit($value);
}

function synchy_normalize_application_password(string $value): string
{
	$value = sanitize_text_field($value);

	return (string) preg_replace('/\s+/', '', $value);
}

function synchy_sanitize_site_sync_options($value): array
{
	$value = is_array($value) ? $value : [];
	$existing = get_option(synchy_site_sync_option_key(SYNCHY_SITE_SYNC_OPTIONS), []);

	if (!is_array($existing)) {
		$existing = [];
	}

	$sanitized = synchy_get_site_sync_defaults();
	$sanitized['destination_url'] = synchy_sanitize_site_sync_url((string) ($value['destination_url'] ?? ''));
	$sanitized['destination_username'] = trim(sanitize_text_field((string) ($value['destination_username'] ?? '')));

	$raw_password = isset($value['destination_application_password']) ? (string) $value['destination_application_password'] : '';
	$normalized_password = synchy_normalize_application_password($raw_password);

	if ($normalized_password === '' && !empty($existing['destination_application_password'])) {
		$normalized_password = (string) $existing['destination_application_password'];
	}

	$sanitized['destination_application_password'] = $normalized_password;
	$sanitized['verify_ssl'] = empty($value['verify_ssl']) ? 0 : 1;

	$scope_definitions = synchy_get_sync_scope_definitions();
	$scope_input_present = !empty($value['sync_scope_selection_present']);
	$existing_has_selected_scope = false;

	foreach ($scope_definitions as $scope) {
		$option_key = (string) $scope['option_key'];

		if (array_key_exists($option_key, $value)) {
			$scope_input_present = true;
		}

		if (!empty($existing[$option_key])) {
			$existing_has_selected_scope = true;
		}
	}

	foreach ($scope_definitions as $scope_id => $scope) {
		$option_key = (string) $scope['option_key'];

		if ($scope_input_present) {
			$sanitized[$option_key] = empty($value[$option_key]) ? 0 : 1;
			continue;
		}

		if ($existing_has_selected_scope && array_key_exists($option_key, $existing)) {
			$sanitized[$option_key] = empty($existing[$option_key]) ? 0 : 1;
			continue;
		}

		// Pages, Posts, and Menus (db_content/db_options/db_taxonomies) are what "sync my site"
		// means to most users, so they default on even toward a production-looking destination.
		// Forms (db_wp_formy) stays gated behind synchy_is_production_like_destination() -- it's
		// third-party plugin data, not something every user is expecting to move by default.
		$is_default_on_database_scope = in_array($scope_id, ['db_content', 'db_options', 'db_taxonomies'], true);
		$sanitized[$option_key] = synchy_is_production_like_destination($sanitized)
			&& (string) ($scope['group'] ?? '') === 'database'
			&& !$is_default_on_database_scope
			? 0
			: 1;
	}

	return $sanitized;
}

function synchy_get_site_sync_options(): array
{
	$saved = get_option(synchy_site_sync_option_key(SYNCHY_SITE_SYNC_OPTIONS), []);

	if (!is_array($saved)) {
		$saved = [];
	}

	$options = wp_parse_args($saved, synchy_get_site_sync_defaults());
	$options['destination_url'] = synchy_sanitize_site_sync_url((string) ($options['destination_url'] ?? ''));
	$options['destination_username'] = trim(sanitize_text_field((string) ($options['destination_username'] ?? '')));
	$options['destination_application_password'] = synchy_normalize_application_password((string) ($options['destination_application_password'] ?? ''));
	$options['verify_ssl'] = empty($options['verify_ssl']) ? 0 : 1;

	$scope_selected = false;

	foreach (synchy_get_sync_scope_definitions() as $scope) {
		$option_key = (string) $scope['option_key'];
		$options[$option_key] = empty($options[$option_key]) ? 0 : 1;

		if (!empty($options[$option_key])) {
			$scope_selected = true;
		}
	}

	if (!$scope_selected) {
		foreach (synchy_get_sync_scope_definitions() as $scope) {
			$options[(string) $scope['option_key']] = 1;
		}
	}

	return $options;
}

function synchy_ensure_site_sync_options_not_autoloaded(): void
{
	global $wpdb;

	if (!is_object($wpdb)) {
		return;
	}

	$active_profile_id = synchy_get_active_site_sync_profile_id();

	foreach (synchy_get_site_sync_profile_ids() as $profile_id) {
		$option_name = synchy_site_sync_option_key(SYNCHY_SITE_SYNC_OPTIONS, $profile_id);
		$option_exists = $wpdb->get_var(
			$wpdb->prepare(
				"SELECT option_id FROM {$wpdb->options} WHERE option_name = %s LIMIT 1",
				$option_name
			)
		);

		if ($option_exists === null) {
			if ($profile_id === $active_profile_id) {
				add_option($option_name, synchy_get_site_sync_defaults(), '', false);
			}
			continue;
		}

		$wpdb->update(
			$wpdb->options,
			['autoload' => 'off'],
			['option_name' => $option_name],
			['%s'],
			['%s']
		);
	}
}

function synchy_get_site_sync_save_url(): string
{
	return admin_url('admin-post.php');
}

function synchy_render_site_sync_save_fields(): void
{
	wp_nonce_field('synchy_save_site_sync_options', 'synchy_site_sync_nonce');
	echo '<input type="hidden" name="action" value="synchy_save_site_sync_options" />';
}

function synchy_handle_save_site_sync_options(): void
{
	if (!current_user_can('manage_options')) {
		wp_die(esc_html__('You are not allowed to save Synchy Sync settings.', 'synchy'), 403);
	}

	check_admin_referer('synchy_save_site_sync_options', 'synchy_site_sync_nonce');

	$options = isset($_POST[SYNCHY_SITE_SYNC_OPTIONS])
		? synchy_sanitize_site_sync_options(wp_unslash($_POST[SYNCHY_SITE_SYNC_OPTIONS]))
		: synchy_get_site_sync_options();

	synchy_save_site_sync_options($options);

	$redirect = wp_get_referer();

	if (!$redirect) {
		$redirect = admin_url('admin.php?page=freesiem-synchy&tab=sync');
	}

	wp_safe_redirect(add_query_arg('settings-updated', 'true', remove_query_arg('settings-updated', $redirect)));
	exit;
}

function synchy_render_site_sync_profile_switcher(): void
{
	$active_profile_id = synchy_get_active_site_sync_profile_id();
	$current_url = add_query_arg(null, null);
	?>
	<div class="synchy-field">
		<label class="synchy-label"><?php esc_html_e('Destination Site', 'synchy'); ?></label>
		<div class="synchy-input-row" style="gap: 6px;">
			<?php foreach (synchy_get_site_sync_profile_ids() as $profile_id) : ?>
				<?php
				$switch_url = wp_nonce_url(
					add_query_arg(
						[
							'action' => 'synchy_switch_site_sync_profile',
							'profile_id' => $profile_id,
							'redirect_to' => rawurlencode($current_url),
						],
						admin_url('admin-post.php')
					),
					'synchy_switch_site_sync_profile',
					'synchy_site_sync_profile_nonce'
				);
				?>
				<a
					href="<?php echo esc_url($switch_url); ?>"
					class="button<?php echo $profile_id === $active_profile_id ? ' button-primary' : ''; ?>"
					<?php echo $profile_id === $active_profile_id ? 'aria-disabled="true" onclick="return false;"' : ''; ?>
				>
					<?php echo esc_html(synchy_get_site_sync_profile_short_label($profile_id)); ?>
				</a>
			<?php endforeach; ?>
		</div>
		<p class="synchy-field-note"><?php esc_html_e('Each site keeps its own saved URL, credentials, connection status, and Sync history.', 'synchy'); ?></p>
	</div>
	<?php
}

function synchy_handle_switch_site_sync_profile(): void
{
	if (!current_user_can('manage_options')) {
		wp_die(esc_html__('You are not allowed to change the Sync destination site.', 'synchy'), 403);
	}

	check_admin_referer('synchy_switch_site_sync_profile', 'synchy_site_sync_profile_nonce');

	$profile_id = isset($_REQUEST['profile_id']) ? sanitize_key(wp_unslash((string) $_REQUEST['profile_id'])) : 'a';
	synchy_set_active_site_sync_profile_id($profile_id);
	synchy_ensure_site_sync_options_not_autoloaded();

	$redirect = isset($_REQUEST['redirect_to']) ? esc_url_raw(wp_unslash((string) $_REQUEST['redirect_to'])) : '';

	if ($redirect === '') {
		$redirect = wp_get_referer();
	}

	if (!$redirect) {
		$redirect = admin_url('admin.php?page=synchy-site-sync');
	}

	wp_safe_redirect($redirect);
	exit;
}

function synchy_save_site_sync_options(array $options): array
{
	$options = synchy_sanitize_site_sync_options($options);

	update_option(synchy_site_sync_option_key(SYNCHY_SITE_SYNC_OPTIONS), $options, false);
	synchy_ensure_site_sync_options_not_autoloaded();

	return $options;
}

function synchy_get_site_sync_password_hint(array $options): string
{
	$password = (string) ($options['destination_application_password'] ?? '');

	if ($password === '') {
		return __('No application password is saved yet.', 'synchy');
	}

	return sprintf(
		/* translators: %s: final 4 characters of the saved application password */
		__('Application password saved. Ending in %s.', 'synchy'),
		substr($password, -4)
	);
}

function synchy_get_sync_last_time(): int
{
	return max(0, (int) get_option(synchy_site_sync_option_key(SYNCHY_SYNC_LAST_TIME_OPTION), 0));
}

function synchy_build_sync_connection_fingerprint(array $options): string
{
	$options = synchy_sanitize_site_sync_options($options);

	return hash(
		'sha256',
		implode(
			'|',
			[
				(string) ($options['destination_url'] ?? ''),
				(string) ($options['destination_username'] ?? ''),
				(string) ($options['destination_application_password'] ?? ''),
				empty($options['verify_ssl']) ? '0' : '1',
			]
		)
	);
}

function synchy_get_sync_connection_state(): array
{
	$value = get_option(synchy_site_sync_option_key(SYNCHY_SYNC_CONNECTION_STATE_OPTION), []);

	return is_array($value) ? $value : [];
}

function synchy_set_sync_connection_state(array $state): void
{
	update_option(synchy_site_sync_option_key(SYNCHY_SYNC_CONNECTION_STATE_OPTION), $state, false);
}

function synchy_get_current_sync_connection_state(array $options): array
{
	$state = synchy_get_sync_connection_state();

	if ($state === []) {
		return [];
	}

	if ((string) ($state['fingerprint'] ?? '') !== synchy_build_sync_connection_fingerprint($options)) {
		return [];
	}

	return $state;
}

function synchy_store_sync_connection_success(array $options, array $remote_site): array
{
	$state = [
		'status' => 'connected',
		'fingerprint' => synchy_build_sync_connection_fingerprint($options),
		'checked_at' => gmdate('c'),
		'message' => __('Destination site is ready for Sync.', 'synchy'),
		'remoteSite' => $remote_site,
	];

	synchy_set_sync_connection_state($state);

	return $state;
}

function synchy_store_sync_connection_error(array $options, string $message): array
{
	$state = [
		'status' => 'error',
		'fingerprint' => synchy_build_sync_connection_fingerprint($options),
		'checked_at' => gmdate('c'),
		'message' => $message,
		'remoteSite' => [],
	];

	synchy_set_sync_connection_state($state);

	return $state;
}

function synchy_set_sync_last_time(int $timestamp): void
{
	update_option(synchy_site_sync_option_key(SYNCHY_SYNC_LAST_TIME_OPTION), max(0, $timestamp), false);
}

function synchy_get_sync_status(): array
{
	$value = get_option(synchy_site_sync_option_key(SYNCHY_SYNC_STATUS_OPTION), []);

	return is_array($value) ? $value : [];
}

function synchy_set_sync_status(array $status): void
{
	update_option(synchy_site_sync_option_key(SYNCHY_SYNC_STATUS_OPTION), $status, false);
}

function synchy_get_site_sync_site_id(): string
{
	$site_id = (string) get_option(synchy_site_sync_option_key(SYNCHY_SITE_SYNC_SITE_ID_OPTION), '');

	if ($site_id === '') {
		$site_id = function_exists('wp_generate_uuid4') ? wp_generate_uuid4() : md5(home_url('/') . '|' . wp_salt('auth'));
		update_option(synchy_site_sync_option_key(SYNCHY_SITE_SYNC_SITE_ID_OPTION), $site_id, false);
	}

	return $site_id;
}

function synchy_normalize_site_sync_version($version): array
{
	$version = is_array($version) ? $version : [];

	// Legacy records only stored a flat incrementing `number` (v13, v14, ...).
	// Fold that into the patch slot so existing sites keep their ordering
	// once they move to semver-style major.minor.patch versions.
	$has_semver_parts = isset($version['major']) || isset($version['minor']) || isset($version['patch']);
	$legacy_number = max(0, (int) ($version['number'] ?? 0));

	return [
		'siteId' => (string) ($version['siteId'] ?? synchy_get_site_sync_site_id()),
		'major' => max(0, (int) ($version['major'] ?? 0)),
		'minor' => max(0, (int) ($version['minor'] ?? 0)),
		'patch' => $has_semver_parts ? max(0, (int) ($version['patch'] ?? 0)) : $legacy_number,
		'syncId' => sanitize_text_field((string) ($version['syncId'] ?? '')),
		'sourceUrl' => esc_url_raw((string) ($version['sourceUrl'] ?? '')),
		'destinationUrl' => esc_url_raw((string) ($version['destinationUrl'] ?? '')),
		'updatedAt' => sanitize_text_field((string) ($version['updatedAt'] ?? '')),
		'updatedBy' => sanitize_text_field((string) ($version['updatedBy'] ?? '')),
		'mode' => sanitize_key((string) ($version['mode'] ?? '')),
		'overridden' => !empty($version['overridden']),
	];
}

function synchy_site_sync_version_is_set(array $version): bool
{
	return ((int) ($version['major'] ?? 0)) > 0
		|| ((int) ($version['minor'] ?? 0)) > 0
		|| ((int) ($version['patch'] ?? 0)) > 0;
}

function synchy_site_sync_version_string(array $version): string
{
	return sprintf(
		'%d.%d.%d',
		max(0, (int) ($version['major'] ?? 0)),
		max(0, (int) ($version['minor'] ?? 0)),
		max(0, (int) ($version['patch'] ?? 0))
	);
}

/**
 * Returns <0 if $a is older than $b, 0 if equal, >0 if $a is newer than $b.
 */
function synchy_compare_site_sync_versions(array $a, array $b): int
{
	return version_compare(synchy_site_sync_version_string($a), synchy_site_sync_version_string($b));
}

function synchy_parse_site_sync_version_string(string $raw)
{
	$raw = trim($raw);

	if (!preg_match('/^(\d+)\.(\d+)\.(\d+)$/', $raw, $matches)) {
		return new WP_Error(
			'synchy_invalid_site_sync_version',
			__('Enter a version in major.minor.patch format, e.g. 1.0.1.', 'synchy')
		);
	}

	return [
		'major' => (int) $matches[1],
		'minor' => (int) $matches[2],
		'patch' => (int) $matches[3],
	];
}

function synchy_get_site_sync_version(): array
{
	$status = synchy_get_sync_status();

	if (!empty($status['siteVersion']) && is_array($status['siteVersion'])) {
		return synchy_normalize_site_sync_version($status['siteVersion']);
	}

	$state = synchy_get_sync_state();

	if (!empty($state['site_version']) && is_array($state['site_version'])) {
		return synchy_normalize_site_sync_version($state['site_version']);
	}

	return synchy_normalize_site_sync_version([
		'siteId' => synchy_get_site_sync_site_id(),
		'major' => 0,
		'minor' => 0,
		'patch' => 0,
		'sourceUrl' => home_url('/'),
	]);
}

function synchy_build_next_site_sync_version(array $options, string $sync_id, string $mode): array
{
	$current = synchy_get_site_sync_version();
	$user = wp_get_current_user();

	return synchy_normalize_site_sync_version([
		'siteId' => (string) ($current['siteId'] ?? synchy_get_site_sync_site_id()),
		'major' => max(0, (int) ($current['major'] ?? 0)),
		'minor' => max(0, (int) ($current['minor'] ?? 0)),
		'patch' => max(0, (int) ($current['patch'] ?? 0)) + 1,
		'syncId' => $sync_id,
		'sourceUrl' => home_url('/'),
		'destinationUrl' => (string) ($options['destination_url'] ?? ''),
		'updatedAt' => gmdate('c'),
		'updatedBy' => $user instanceof WP_User ? (string) $user->user_login : '',
		'mode' => $mode,
	]);
}

/**
 * Manually pin the local site sync version, e.g. to correct drift when the
 * live site reports a stale/older version than what's actually deployed.
 */
function synchy_override_site_sync_version(string $raw_version)
{
	$parsed = synchy_parse_site_sync_version_string($raw_version);

	if (is_wp_error($parsed)) {
		return $parsed;
	}

	$current = synchy_get_site_sync_version();
	$user = wp_get_current_user();

	return synchy_apply_site_sync_version([
		'siteId' => (string) ($current['siteId'] ?? synchy_get_site_sync_site_id()),
		'major' => $parsed['major'],
		'minor' => $parsed['minor'],
		'patch' => $parsed['patch'],
		'syncId' => 'manual-override-' . gmdate('YmdHis'),
		'sourceUrl' => home_url('/'),
		'destinationUrl' => (string) ($current['destinationUrl'] ?? ''),
		'updatedAt' => gmdate('c'),
		'updatedBy' => $user instanceof WP_User ? (string) $user->user_login : '',
		'mode' => 'override',
		'overridden' => true,
	]);
}

function synchy_apply_site_sync_version(array $version): array
{
	$version = synchy_normalize_site_sync_version($version);
	$status = synchy_get_sync_status();
	$status['siteVersion'] = $version;
	synchy_set_sync_status($status);
	$state = synchy_get_sync_state();
	$state['site_version'] = $version;
	synchy_write_sync_state($state);

	return $version;
}

function synchy_maybe_adopt_remote_site_sync_version(array $remote_site): void
{
	if (empty($remote_site['siteVersion']) || !is_array($remote_site['siteVersion'])) {
		return;
	}

	$local_version = synchy_get_site_sync_version();

	if (synchy_site_sync_version_is_set($local_version)) {
		return;
	}

	$remote_version = synchy_normalize_site_sync_version($remote_site['siteVersion']);
	$remote_source_url = untrailingslashit((string) ($remote_version['sourceUrl'] ?? ''));
	$local_home_url = untrailingslashit(home_url('/'));

	if ($remote_source_url === '' || $local_home_url === '' || $remote_source_url !== $local_home_url) {
		return;
	}

	synchy_apply_site_sync_version($remote_version);
}

function synchy_get_site_sync_version_display_label(): string
{
	$version = synchy_get_site_sync_version();

	return synchy_site_sync_version_is_set($version)
		? sprintf(__('Site Sync v%s', 'synchy'), synchy_site_sync_version_string($version))
		: __('Site Sync unversioned', 'synchy');
}

function synchy_get_site_sync_version_display_title(): string
{
	$version = synchy_get_site_sync_version();
	$parts = [synchy_get_site_sync_version_display_label()];

	if (!empty($version['updatedAt'])) {
		$timestamp = strtotime((string) $version['updatedAt']);
		$parts[] = sprintf(
			__('Updated: %s', 'synchy'),
			$timestamp
				? get_date_from_gmt(gmdate('Y-m-d H:i:s', $timestamp), get_option('date_format') . ' ' . get_option('time_format'))
				: (string) $version['updatedAt']
		);
	}

	if (!empty($version['updatedBy'])) {
		$parts[] = sprintf(__('By: %s', 'synchy'), (string) $version['updatedBy']);
	}

	if (!empty($version['mode'])) {
		$parts[] = sprintf(__('Mode: %s', 'synchy'), (string) $version['mode']);
	}

	return implode(' | ', $parts);
}

function synchy_reset_sync_state(): void
{
	delete_option(SYNCHY_SYNC_JOB_OPTION);
	delete_option(SYNCHY_SYNC_STATUS_OPTION);
	delete_option(SYNCHY_SYNC_LAST_TIME_OPTION);

	$state_path = synchy_get_sync_state_path();
	if ($state_path !== '' && is_file($state_path)) {
		@unlink($state_path);
	}

	$temp_root = synchy_get_sync_temp_root();
	if ($temp_root !== '' && is_dir($temp_root)) {
		synchy_rrmdir($temp_root);
	}
}

function synchy_sync_phase_label(string $phase): string
{
	return match ($phase) {
		'building_package' => __('Building Sync Package', 'synchy'),
		'sending_package' => __('Sending Package', 'synchy'),
		'applying_destination' => __('Applying on Destination', 'synchy'),
		'finalizing' => __('Finalizing Sync', 'synchy'),
		'complete' => __('Complete', 'synchy'),
		'error' => __('Error', 'synchy'),
		default => __('Preparing Sync', 'synchy'),
	};
}

function synchy_get_sync_stage_definitions(): array
{
	return [
		'building_package' => [
			'label' => __('Build Delta Package', 'synchy'),
			'description' => __('Calculate the selected file and database changes and package them for delivery.', 'synchy'),
		],
		'sending_package' => [
			'label' => __('Send Package', 'synchy'),
			'description' => __('Upload the selected delta package to the configured destination site.', 'synchy'),
		],
		'applying_destination' => [
			'label' => __('Apply on Destination', 'synchy'),
			'description' => __('Wait for the destination site to apply the incoming files and database rows.', 'synchy'),
		],
		'finalizing' => [
			'label' => __('Finalize State', 'synchy'),
			'description' => __('Store the new Sync baseline and update the final run summary.', 'synchy'),
		],
		'complete' => [
			'label' => __('Done', 'synchy'),
			'description' => __('The selected Sync changes have finished processing.', 'synchy'),
		],
	];
}

function synchy_get_sync_stage_order(): array
{
	return array_keys(synchy_get_sync_stage_definitions());
}

function synchy_get_sync_stage_index(string $phase): int
{
	$order = synchy_get_sync_stage_order();
	$index = array_search($phase, $order, true);

	return $index === false ? -1 : (int) $index;
}

function synchy_get_sync_stage_items(array $job): array
{
	$definitions = synchy_get_sync_stage_definitions();
	$status = (string) ($job['status'] ?? '');
	$phase = (string) ($job['phase'] ?? '');
	$active_phase = $status === 'error' ? (string) ($job['last_phase'] ?? '') : $phase;
	$active_index = synchy_get_sync_stage_index($active_phase);
	$items = [];

	foreach ($definitions as $stage_key => $definition) {
		$index = synchy_get_sync_stage_index($stage_key);
		$state = 'pending';

		if ($status === 'complete') {
			$state = 'complete';
		} elseif ($status === 'error') {
			if ($active_index >= 0 && $index < $active_index) {
				$state = 'complete';
			} elseif ($active_index >= 0 && $index === $active_index) {
				$state = 'error';
			}
		} elseif ($status === 'running') {
			if ($active_index >= 0 && $index < $active_index) {
				$state = 'complete';
			} elseif ($active_index >= 0 && $index === $active_index) {
				$state = 'active';
			}
		}

		$items[] = [
			'key' => $stage_key,
			'label' => (string) $definition['label'],
			'description' => (string) $definition['description'],
			'state' => $state,
		];
	}

	return $items;
}

function synchy_update_sync_job(array $job): array
{
	if (!isset($job['created_at']) || !is_string($job['created_at']) || $job['created_at'] === '') {
		$job['created_at'] = gmdate('c');
	}

	$job['updated_at'] = gmdate('c');
	update_option(synchy_site_sync_option_key(SYNCHY_SYNC_JOB_OPTION), $job, false);

	return $job;
}

function synchy_get_sync_job(): array
{
	$value = get_option(synchy_site_sync_option_key(SYNCHY_SYNC_JOB_OPTION), []);

	return is_array($value) ? $value : [];
}

function synchy_get_running_sync_job(): array
{
	$job = synchy_get_visible_sync_job();

	return (($job['status'] ?? '') === 'running') ? $job : [];
}

function synchy_build_sync_job_response(array $job): array
{
	if ($job === []) {
		return [
			'stages' => synchy_get_sync_stage_items([]),
		];
	}

	return [
		'id' => (string) ($job['job_id'] ?? ''),
		'syncId' => (string) ($job['sync_id'] ?? ''),
		'status' => (string) ($job['status'] ?? ''),
		'runMode' => (string) ($job['run_mode'] ?? 'delta'),
		'resumable' => !empty($job['resumable']),
		'pauseRequested' => !empty($job['pause_requested']),
		'phase' => (string) ($job['phase'] ?? ''),
		'phaseLabel' => synchy_sync_phase_label((string) ($job['phase'] ?? '')),
		'message' => (string) ($job['message'] ?? ''),
		'progress' => (int) round((float) ($job['progress'] ?? 0)),
		'createdAt' => (string) ($job['created_at'] ?? ''),
		'updatedAt' => (string) ($job['updated_at'] ?? ''),
		'destinationUrl' => (string) ($job['destination_url'] ?? ''),
		'filesCount' => (int) ($job['files_count'] ?? 0),
		'dbRows' => (int) ($job['db_rows'] ?? 0),
		'totalBatches' => (int) ($job['total_batches'] ?? 0),
		'completedBatches' => (int) ($job['completed_batches'] ?? 0),
		'currentBatchIndex' => (int) ($job['current_batch_index'] ?? 0),
		'currentBatchLabel' => (string) ($job['current_batch_label'] ?? ''),
		'completedWorkUnits' => (int) ($job['completed_work_units'] ?? 0),
		'totalWorkUnits' => (int) ($job['total_work_units'] ?? 0),
		'selectedScopeLabels' => array_values(array_filter((array) ($job['selected_scope_labels'] ?? []), 'is_string')),
		'batches' => array_values(array_map(
			static function (array $batch): array {
				return [
					'batchId' => (string) ($batch['batch_id'] ?? ''),
					'type' => (string) ($batch['type'] ?? ''),
					'scopeId' => (string) ($batch['scope_id'] ?? ''),
					'label' => (string) ($batch['label'] ?? ''),
					'sequence' => (int) ($batch['sequence'] ?? 0),
					'status' => (string) ($batch['status'] ?? 'pending'),
					'fileCount' => (int) ($batch['file_count'] ?? 0),
					'dbRows' => (int) ($batch['db_rows'] ?? 0),
					'workUnits' => (int) ($batch['work_units'] ?? 0),
					'error' => (string) ($batch['error_message'] ?? ''),
				];
			},
			array_values(array_filter((array) ($job['batches'] ?? []), 'is_array'))
		)),
		'stages' => synchy_get_sync_stage_items($job),
	];
}

function synchy_start_sync_job(array $options): array
{
	return synchy_update_sync_job([
		'job_id' => wp_generate_uuid4(),
		'run_mode' => 'delta',
		'status' => 'running',
		'phase' => 'building_package',
		'progress' => 10,
		'message' => __('Reviewing the selected scopes and building the Sync package.', 'synchy'),
		'created_at' => gmdate('c'),
		'destination_url' => (string) ($options['destination_url'] ?? ''),
		'selected_scope_labels' => synchy_get_sync_scope_labels(synchy_get_selected_sync_scope_ids($options)),
		'files_count' => 0,
		'db_rows' => 0,
	]);
}

function synchy_mark_sync_job_error(array $job, string $message): array
{
	if (($job['phase'] ?? '') !== 'error') {
		$job['last_phase'] = (string) ($job['phase'] ?? '');
	}

	$job['status'] = 'error';
	$job['phase'] = 'error';
	$job['message'] = $message;
	$job['progress'] = 100;

	return synchy_update_sync_job($job);
}

function synchy_write_full_sync_batch_payload(string $job_dir, array $batch): array|WP_Error
{
	$sequence = (int) ($batch['sequence'] ?? 0);
	$payload_path = wp_normalize_path(trailingslashit($job_dir) . 'batch-' . str_pad((string) $sequence, 3, '0', STR_PAD_LEFT) . '.json');
	$json = wp_json_encode(
		[
			'files' => array_values((array) ($batch['files'] ?? [])),
			'tables' => (array) ($batch['tables'] ?? []),
		],
		JSON_UNESCAPED_SLASHES
	);

	if ($json === false || file_put_contents($payload_path, $json) === false) {
		return new WP_Error('synchy_full_sync_batch_payload_failed', __('Synchy could not save the full Sync batch payload.', 'synchy'));
	}

	return [
		'payload_path' => $payload_path,
	];
}

function synchy_read_full_sync_batch_payload(array $batch): array
{
	$path = (string) ($batch['payload_path'] ?? '');

	if ($path === '' || !is_readable($path)) {
		return [
			'files' => [],
			'tables' => [],
		];
	}

	$decoded = json_decode((string) file_get_contents($path), true);

	return is_array($decoded) ? $decoded : ['files' => [], 'tables' => []];
}

function synchy_write_full_sync_next_state(string $job_dir, array $next_state): array|WP_Error
{
	$path = wp_normalize_path(trailingslashit($job_dir) . 'next-state.json');
	$json = wp_json_encode($next_state, JSON_UNESCAPED_SLASHES);

	if ($json === false || file_put_contents($path, $json) === false) {
		return new WP_Error('synchy_full_sync_next_state_failed', __('Synchy could not save the full Sync baseline state.', 'synchy'));
	}

	return [
		'next_state_path' => $path,
	];
}

function synchy_read_full_sync_next_state(array $job): array
{
	$path = (string) ($job['next_state_path'] ?? '');

	if ($path !== '' && is_readable($path)) {
		$decoded = json_decode((string) file_get_contents($path), true);

		if (is_array($decoded)) {
			return $decoded;
		}
	}

	return isset($job['next_state']) && is_array($job['next_state']) ? $job['next_state'] : [];
}

function synchy_build_full_sync_job(array $options, array $payload)
{
	$job_id = wp_generate_uuid4();
	$job_dir = synchy_prepare_sync_job_dir($job_id);

	if (is_wp_error($job_dir)) {
		return $job_dir;
	}

	$batches = synchy_build_full_sync_batches(
		(array) ($payload['file_delta'] ?? []),
		(array) ($payload['db_delta'] ?? [])
	);
	$total_work_units = 0;
	$files_count = 0;
	$db_rows = 0;

	foreach ($batches as &$batch) {
		$payload_written = synchy_write_full_sync_batch_payload($job_dir, $batch);

		if (is_wp_error($payload_written)) {
			synchy_rrmdir($job_dir);
			return $payload_written;
		}

		$batch['payload_path'] = (string) ($payload_written['payload_path'] ?? '');
		unset($batch['files'], $batch['tables']);
		$total_work_units += (int) ($batch['work_units'] ?? 0);
		$files_count += (int) ($batch['file_count'] ?? 0);
		$db_rows += (int) ($batch['db_rows'] ?? 0);
	}
	unset($batch);

	$next_state_written = synchy_write_full_sync_next_state($job_dir, (array) ($payload['next_state'] ?? []));

	if (is_wp_error($next_state_written)) {
		synchy_rrmdir($job_dir);
		return $next_state_written;
	}

	return synchy_update_sync_job([
		'job_id' => $job_id,
		'sync_id' => (string) (($payload['summary']['syncId'] ?? '') ?: ('full-' . gmdate('YmdHis') . '-' . strtolower(wp_generate_password(6, false, false)))),
		'worker_token' => wp_generate_password(32, false, false),
		'profile_id' => synchy_get_active_site_sync_profile_id(),
		'run_mode' => 'full',
		'status' => 'running',
		'resumable' => true,
		'pause_requested' => false,
		'phase' => 'building_package',
		'progress' => 1,
		'message' => __('Preparing the full Sync batch plan.', 'synchy'),
		'created_at' => gmdate('c'),
		'started_at_unix' => microtime(true),
		'destination_url' => (string) ($options['destination_url'] ?? ''),
		'selected_scope_labels' => (array) (($payload['summary']['selectedScopeLabels'] ?? [])),
		'selected_scope_ids' => (array) (($payload['summary']['selectedScopes'] ?? [])),
		'options_signature' => synchy_build_sync_options_signature($options),
		'files_count' => $files_count,
		'db_rows' => $db_rows,
		'total_batches' => count($batches),
		'completed_batches' => 0,
		'current_batch_index' => 0,
		'current_batch_label' => '',
		'completed_work_units' => 0,
		'total_work_units' => $total_work_units,
		'batches' => $batches,
		'next_state_path' => (string) ($next_state_written['next_state_path'] ?? ''),
		'summary' => [
			'syncId' => (string) ($payload['summary']['syncId'] ?? ''),
			'syncedAt' => (int) ($payload['summary']['syncedAt'] ?? time()),
		],
		'temp_dir' => $job_dir,
	]);
}

function synchy_build_sync_manual_baseline_fingerprints(array $selected_scope_ids): array
{
	global $wpdb;

	$specs = synchy_get_sync_table_specs();
	$fingerprints = [];

	if (in_array('db_options', $selected_scope_ids, true)) {
		$fingerprints[$wpdb->options] = synchy_build_sync_table_fingerprints(
			synchy_get_sync_option_rows(),
			(array) ($specs[$wpdb->options]['key_columns'] ?? [])
		);
	}

	if (in_array('db_taxonomies', $selected_scope_ids, true)) {
		foreach ([$wpdb->terms, $wpdb->term_taxonomy, $wpdb->term_relationships] as $table) {
			$fingerprints[$table] = synchy_build_sync_table_fingerprints(
				synchy_fetch_all_rows_from_table($table),
				(array) ($specs[$table]['key_columns'] ?? [])
			);
		}
	}

	if (in_array('db_wp_formy', $selected_scope_ids, true)) {
		foreach (synchy_get_wp_formy_sync_tables() as $table) {
			$fingerprints[$table] = synchy_build_sync_table_fingerprints(
				synchy_fetch_all_rows_from_table($table),
				(array) ($specs[$table]['key_columns'] ?? [])
			);
		}
	}

	return $fingerprints;
}

function synchy_get_sync_current_file_scope_times(array $selected_scope_ids): array
{
	$delta = synchy_collect_sync_file_delta(
		[
			'scope_sync_times' => [],
			'file_paths' => [],
		],
		$selected_scope_ids,
		true
	);
	$times = [];

	foreach ((array) ($delta['files'] ?? []) as $file) {
		$scope_id = (string) ($file['scope_id'] ?? '');

		if ($scope_id === '') {
			continue;
		}

		$times[$scope_id] = max((int) ($times[$scope_id] ?? 0), (int) ($file['mtime'] ?? 0));
	}

	return $times;
}

function synchy_get_sync_current_content_scope_time(): int
{
	global $wpdb;

	$value = $wpdb->get_var(
		'SELECT MAX(UNIX_TIMESTAMP(`post_modified_gmt`)) FROM `' . str_replace('`', '``', $wpdb->posts) . '`'
	);

	return min(time(), max(0, (int) $value));
}

function synchy_build_sync_scope_time_watermarks(array $selected_scope_ids, int $fallback_time): array
{
	$scope_times = [];
	$now = time();
	$fallback_time = min($now, max(0, $fallback_time));

	foreach ($selected_scope_ids as $scope_id) {
		$scope_id = (string) $scope_id;

		if ($scope_id !== '') {
			$scope_times[$scope_id] = $fallback_time;
		}
	}

	foreach (synchy_get_sync_current_file_scope_times(array_values(array_intersect($selected_scope_ids, ['files_plugins', 'files_themes', 'files_uploads', 'files_mu_plugins']))) as $scope_id => $time) {
		$scope_times[(string) $scope_id] = min($now, max((int) ($scope_times[(string) $scope_id] ?? 0), (int) $time, $fallback_time));
	}

	if (in_array('db_content', $selected_scope_ids, true)) {
		$scope_times['db_content'] = min($now, max((int) ($scope_times['db_content'] ?? 0), synchy_get_sync_current_content_scope_time(), $fallback_time));
	}

	return $scope_times;
}

function synchy_mark_sync_baseline_complete(array $raw_options)
{
	$options = synchy_sanitize_site_sync_options($raw_options);
	$validation = synchy_validate_site_sync_options($options);

	if (is_wp_error($validation)) {
		return $validation;
	}

	$selected_scope_ids = synchy_get_selected_sync_scope_ids($options);

	if ($selected_scope_ids === []) {
		return new WP_Error('synchy_sync_no_scope_selected', __('Select at least one file or database scope before marking the baseline.', 'synchy'));
	}

	$sync_time = time();
	$state = synchy_get_sync_state();
	$scope_sync_times = isset($state['scope_sync_times']) && is_array($state['scope_sync_times']) ? $state['scope_sync_times'] : [];

	foreach (synchy_build_sync_scope_time_watermarks($selected_scope_ids, $sync_time) as $scope_id => $scope_time) {
		$scope_sync_times[$scope_id] = max($sync_time, (int) $scope_time);
	}

	$state['last_sync_time'] = $sync_time;
	$state['scope_sync_times'] = $scope_sync_times;
	$state['db_fingerprints'] = array_replace(
		isset($state['db_fingerprints']) && is_array($state['db_fingerprints']) ? $state['db_fingerprints'] : [],
		synchy_build_sync_manual_baseline_fingerprints($selected_scope_ids)
	);
	$state['file_paths'] = array_replace(
		isset($state['file_paths']) && is_array($state['file_paths']) ? $state['file_paths'] : [],
		synchy_get_sync_current_file_paths_by_scope(synchy_get_selected_sync_scope_ids($options, 'files'))
	);

	if (in_array('db_content', $selected_scope_ids, true)) {
		$state['content_post_ids'] = synchy_get_changed_post_ids_for_sync(0);
	}

	$site_version = synchy_build_next_site_sync_version($options, 'manual-baseline-' . gmdate('YmdHis', $sync_time), 'baseline');
	$state['site_version'] = $site_version;

	$write = synchy_write_sync_state($state);

	if (is_wp_error($write)) {
		return $write;
	}

	synchy_set_sync_last_time($sync_time);
	synchy_set_sync_status([
		'status' => 'success',
		'mode' => 'baseline',
		'at' => gmdate('c', $sync_time),
		'lastSyncTime' => $sync_time,
		'destinationUrl' => (string) ($options['destination_url'] ?? ''),
		'filesSynced' => 0,
		'dbRowsSynced' => 0,
		'durationSeconds' => 0,
		'selectedScopes' => $selected_scope_ids,
		'selectedScopeLabels' => synchy_get_sync_scope_labels($selected_scope_ids),
		'siteVersion' => $site_version,
		'message' => sprintf(
			/* translators: %s: comma-separated scope labels */
			__('Manual baseline marked for %s. The next Sync preview will calculate deltas from this baseline.', 'synchy'),
			implode(', ', synchy_get_sync_scope_labels($selected_scope_ids))
		),
	]);
	synchy_apply_site_sync_version($site_version);

	return [
		'status' => synchy_get_sync_status(),
		'selectedScopes' => $selected_scope_ids,
	];
}

function synchy_get_import_result(): array
{
	$value = get_option(SYNCHY_IMPORT_RESULT_OPTION, []);

	return is_array($value) ? $value : [];
}

function synchy_set_import_result(array $result): void
{
	update_option(SYNCHY_IMPORT_RESULT_OPTION, $result, false);
}

function synchy_get_sync_storage_root(): string
{
	$uploads = wp_upload_dir();

	if (!empty($uploads['error']) || empty($uploads['basedir'])) {
		return '';
	}

	$active_profile_id = synchy_get_active_site_sync_profile_id();
	$dir_name = $active_profile_id === 'a' ? 'synchy-sync' : 'synchy-sync-' . $active_profile_id;

	return wp_normalize_path(trailingslashit((string) $uploads['basedir']) . $dir_name);
}

function synchy_get_sync_state_path(): string
{
	$root = synchy_get_sync_storage_root();

	return $root === '' ? '' : wp_normalize_path(trailingslashit($root) . 'sync-state.json');
}

function synchy_get_sync_temp_root(): string
{
	$root = synchy_get_sync_storage_root();

	return $root === '' ? '' : wp_normalize_path(trailingslashit($root) . 'tmp');
}

function synchy_get_sync_state(): array
{
	$path = synchy_get_sync_state_path();

	if ($path === '' || !is_readable($path)) {
		return [
			'last_sync_time' => synchy_get_sync_last_time(),
			'db_fingerprints' => [],
			'scope_sync_times' => [],
			'file_paths' => [],
		];
	}

	$decoded = json_decode((string) file_get_contents($path), true);

	if (!is_array($decoded)) {
		return [
			'last_sync_time' => synchy_get_sync_last_time(),
			'db_fingerprints' => [],
			'scope_sync_times' => [],
			'file_paths' => [],
		];
	}

	$decoded['last_sync_time'] = max(0, (int) ($decoded['last_sync_time'] ?? synchy_get_sync_last_time()));
	$decoded['db_fingerprints'] = isset($decoded['db_fingerprints']) && is_array($decoded['db_fingerprints'])
		? $decoded['db_fingerprints']
		: [];
	$decoded['scope_sync_times'] = isset($decoded['scope_sync_times']) && is_array($decoded['scope_sync_times'])
		? array_map(static fn($value): int => max(0, (int) $value), $decoded['scope_sync_times'])
		: [];
	$decoded['file_paths'] = isset($decoded['file_paths']) && is_array($decoded['file_paths'])
		? array_map(
			static fn($paths): array => array_values(array_unique(array_filter(array_map('strval', is_array($paths) ? $paths : []), static fn(string $path): bool => $path !== ''))),
			$decoded['file_paths']
		)
		: [];
	$decoded['content_post_ids'] = isset($decoded['content_post_ids']) && is_array($decoded['content_post_ids'])
		? array_values(array_unique(array_map('intval', $decoded['content_post_ids'])))
		: [];

	return $decoded;
}

function synchy_write_sync_state(array $state)
{
	$root = synchy_get_sync_storage_root();
	$path = synchy_get_sync_state_path();

	if ($root === '' || $path === '') {
		return new WP_Error('synchy_sync_state_root_missing', __('Synchy could not resolve the sync state storage folder.', 'synchy'));
	}

	if (!wp_mkdir_p($root)) {
		return new WP_Error('synchy_sync_state_root_failed', __('Synchy could not create the sync state storage folder.', 'synchy'));
	}

	$json = wp_json_encode($state, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);

	if ($json === false || file_put_contents($path, $json) === false) {
		return new WP_Error('synchy_sync_state_write_failed', __('Synchy could not write the sync state file.', 'synchy'));
	}

	return true;
}

function synchy_prepare_sync_temp_dir(string $suffix = '') 
{
	$root = synchy_get_sync_temp_root();

	if ($root === '') {
		return new WP_Error('synchy_sync_temp_root_missing', __('Synchy could not resolve the temporary sync workspace.', 'synchy'));
	}

	if (!wp_mkdir_p($root)) {
		return new WP_Error('synchy_sync_temp_root_failed', __('Synchy could not create the temporary sync workspace.', 'synchy'));
	}

	$dir = wp_normalize_path(
		trailingslashit($root)
		. gmdate('Ymd-His')
		. '-'
		. strtolower(wp_generate_password(6, false, false))
		. ($suffix !== '' ? '-' . sanitize_title($suffix) : '')
	);

	if (!wp_mkdir_p($dir)) {
		return new WP_Error('synchy_sync_temp_dir_failed', __('Synchy could not create the working sync folder.', 'synchy'));
	}

	return $dir;
}

function synchy_get_full_sync_batch_max_bytes(): int
{
	return 50 * 1024 * 1024;
}

function synchy_get_full_sync_batch_max_files(): int
{
	return 500;
}

function synchy_get_full_sync_batch_max_rows(): int
{
	return 100;
}

function synchy_prepare_sync_job_dir(string $job_id)
{
	$root = synchy_get_sync_temp_root();
	$job_id = sanitize_key($job_id);

	if ($root === '' || $job_id === '') {
		return new WP_Error('synchy_sync_job_dir_missing', __('Synchy could not resolve the full Sync job workspace.', 'synchy'));
	}

	if (!wp_mkdir_p($root)) {
		return new WP_Error('synchy_sync_job_dir_root_failed', __('Synchy could not create the full Sync job workspace.', 'synchy'));
	}

	$dir = wp_normalize_path(trailingslashit($root) . $job_id . '-full-sync');

	if (is_dir($dir)) {
		synchy_rrmdir($dir);
	}

	if (!wp_mkdir_p($dir)) {
		return new WP_Error('synchy_sync_job_dir_failed', __('Synchy could not create the working folder for this full Sync job.', 'synchy'));
	}

	return $dir;
}

function synchy_build_sync_options_signature(array $options): string
{
	$selected_scope_ids = synchy_get_selected_sync_scope_ids($options);

	return md5((string) wp_json_encode([
		'destination_url' => (string) ($options['destination_url'] ?? ''),
		'destination_username' => (string) ($options['destination_username'] ?? ''),
		'verify_ssl' => !empty($options['verify_ssl']) ? '1' : '0',
		'selected_scopes' => array_values($selected_scope_ids),
	], JSON_UNESCAPED_SLASHES));
}

function synchy_get_full_sync_worker_lock_timeout(): int
{
	return 120;
}

function synchy_is_full_sync_job_lock_stale(array $job): bool
{
	$acquired_at = (float) ($job['worker_lock_acquired_at'] ?? 0);

	return $acquired_at > 0 && ((microtime(true) - $acquired_at) > synchy_get_full_sync_worker_lock_timeout());
}

function synchy_is_full_sync_job_locked(array $job): bool
{
	$lock_token = (string) ($job['worker_lock_token'] ?? '');

	if ($lock_token === '') {
		return false;
	}

	return !synchy_is_full_sync_job_lock_stale($job);
}

function synchy_acquire_full_sync_job_lock(array $job, string $lock_token)
{
	if (($job['run_mode'] ?? '') !== 'full') {
		return new WP_Error('synchy_full_sync_not_found', __('There is no full Sync job available to lock.', 'synchy'));
	}

	if (synchy_is_full_sync_job_locked($job) && (string) ($job['worker_lock_token'] ?? '') !== $lock_token) {
		return new WP_Error('synchy_full_sync_locked', __('Another Synchy worker is already processing this full Sync.', 'synchy'));
	}

	$job['worker_lock_token'] = $lock_token;
	$job['worker_lock_acquired_at'] = microtime(true);
	$job['worker_last_heartbeat'] = gmdate('c');

	return synchy_update_sync_job($job);
}

function synchy_release_full_sync_job_lock(array $job, string $lock_token = ''): array
{
	if ($lock_token !== '' && (string) ($job['worker_lock_token'] ?? '') !== '' && (string) ($job['worker_lock_token'] ?? '') !== $lock_token) {
		return $job;
	}

	unset($job['worker_lock_token'], $job['worker_lock_acquired_at']);
	$job['worker_last_heartbeat'] = gmdate('c');

	return synchy_update_sync_job($job);
}

function synchy_schedule_full_sync_worker(array $job, int $delay_seconds = 0): array
{
	$worker_token = (string) ($job['worker_token'] ?? '');

	if (($job['run_mode'] ?? '') !== 'full' || $worker_token === '') {
		return $job;
	}

	$profile_id = (string) ($job['profile_id'] ?? synchy_get_active_site_sync_profile_id());

	$timestamp = time() + max(0, $delay_seconds);
	$job['next_run_at'] = gmdate('c', $timestamp);
	$job = synchy_update_sync_job($job);

	if (!wp_next_scheduled('synchy_run_full_sync_worker_event', [$worker_token, $profile_id])) {
		wp_schedule_single_event($timestamp, 'synchy_run_full_sync_worker_event', [$worker_token, $profile_id]);
	}

	return $job;
}

function synchy_trigger_full_sync_worker_async(string $worker_token, string $profile_id = ''): void
{
	if ($worker_token === '') {
		return;
	}

	if ($profile_id === '') {
		$profile_id = synchy_get_active_site_sync_profile_id();
	}

	$ajax_url = admin_url('admin-ajax.php');

	wp_remote_post(
		$ajax_url,
		[
			'timeout' => 1,
			'blocking' => false,
			'sslverify' => false,
			'body' => [
				'action' => 'synchy_run_full_sync_worker',
				'token' => $worker_token,
				'profile_id' => $profile_id,
			],
		]
	);
}

function synchy_is_resumable_sync_job_status(string $status): bool
{
	return in_array($status, ['paused', 'failed_partial'], true);
}

function synchy_get_visible_sync_job(): array
{
	$job = synchy_get_sync_job();

	if ($job === []) {
		return [];
	}

	$status = (string) ($job['status'] ?? '');
	$is_full_sync = (string) ($job['run_mode'] ?? '') === 'full';
	$total_batches = (int) ($job['total_batches'] ?? 0);
	$completed_batches = (int) ($job['completed_batches'] ?? 0);

	if (
		$is_full_sync
		&& $total_batches > 0
		&& $completed_batches < $total_batches
		&& !in_array($status, ['running', 'paused', 'failed_partial'], true)
	) {
		$job['status'] = 'failed_partial';
		$job['phase'] = 'error';
		$job['resumable'] = true;
		$job['message'] = (string) ($job['message'] ?? '') !== ''
			? (string) $job['message']
			: __('This full Sync stopped before all batches completed. Resume Sync to continue from the saved batch plan.', 'synchy');
		$job = synchy_update_sync_job($job);
		$status = 'failed_partial';
	}

	if ($status === 'running') {
		$updated_at = strtotime((string) ($job['updated_at'] ?? $job['created_at'] ?? ''));

		if ($updated_at > 0 && (time() - $updated_at) > 1800) {
			$job['status'] = !empty($job['sync_id']) ? 'failed_partial' : 'error';
			$job['phase'] = 'error';
			$job['progress'] = (int) ($job['progress'] ?? 0);
			$job['message'] = __('This earlier Sync run appears to have been interrupted. Resume it or start a new preview when you are ready.', 'synchy');
			$job['resumable'] = !empty($job['sync_id']);
			synchy_update_sync_job($job);
			return $job;
		}
	}

	if ($status === 'running' || synchy_is_resumable_sync_job_status($status)) {
		return $job;
	}

	return [];
}

function synchy_get_sync_active_theme_slugs(): array
{
	$slugs = [];
	$stylesheet = get_stylesheet();
	$template = get_template();

	if ($stylesheet !== '') {
		$slugs[] = $stylesheet;
	}

	if ($template !== '' && !in_array($template, $slugs, true)) {
		$slugs[] = $template;
	}

	return array_values(array_filter($slugs));
}

function synchy_get_sync_file_targets(array $selected_scope_ids = []): array
{
	$targets = [];
	$selected_scope_ids = $selected_scope_ids === [] ? array_keys(synchy_get_sync_scope_definitions()) : $selected_scope_ids;
	$plugins_dir = wp_normalize_path(WP_CONTENT_DIR . '/plugins');

	if (in_array('files_plugins', $selected_scope_ids, true) && is_dir($plugins_dir)) {
		$targets[] = [
			'scope_id' => 'files_plugins',
			'path' => $plugins_dir,
			'archive_prefix' => 'plugins',
		];
	}

	if (in_array('files_themes', $selected_scope_ids, true)) {
		$themes_dir = wp_normalize_path(WP_CONTENT_DIR . '/themes');
		if (is_dir($themes_dir)) {
			$targets[] = [
				'scope_id' => 'files_themes',
				'path' => $themes_dir,
				'archive_prefix' => 'themes',
			];
		}
	}

	if (in_array('files_mu_plugins', $selected_scope_ids, true)) {
		$mu_plugins_dir = wp_normalize_path(WP_CONTENT_DIR . '/mu-plugins');
		if (is_dir($mu_plugins_dir)) {
			$targets[] = [
				'scope_id' => 'files_mu_plugins',
				'path' => $mu_plugins_dir,
				'archive_prefix' => 'mu-plugins',
			];
		}
	}

	$uploads = wp_upload_dir();

	if (
		in_array('files_uploads', $selected_scope_ids, true)
		&& empty($uploads['error'])
		&& !empty($uploads['basedir'])
		&& is_dir((string) $uploads['basedir'])
	) {
		$targets[] = [
			'scope_id' => 'files_uploads',
			'path' => wp_normalize_path((string) $uploads['basedir']),
			'archive_prefix' => 'uploads',
		];
	}

	return $targets;
}

/**
 * Upload sub-folders the destination owns (e.g. a plugin's own database backups, signed documents).
 * AJ Core declares them through this filter; Synchy never sends files into them and never deletes
 * from them. Empty until a plugin declares its folders -- Synchy keeps no list of other plugins' paths.
 */
function synchy_get_live_owned_upload_dirs(): array
{
	$dirs = [];

	foreach ((array) apply_filters('synchy_live_owned_upload_dirs', []) as $dir) {
		$dir = trim(wp_normalize_path((string) $dir), '/');

		if ($dir !== '' && !str_contains($dir, '..')) {
			$dirs[] = $dir;
		}
	}

	return array_values(array_unique($dirs));
}

/** Dry-run listing: each declared live-owned upload folder, whether it exists here and how many files it holds (capped). */
function synchy_describe_live_owned_upload_dirs(): array
{
	$uploads = wp_get_upload_dir();
	$base = trailingslashit((string) ($uploads['basedir'] ?? WP_CONTENT_DIR . '/uploads'));
	$out = [];

	foreach (synchy_get_live_owned_upload_dirs() as $dir) {
		$path = $base . $dir;
		$count = 0;

		if (is_dir($path)) {
			$iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($path, FilesystemIterator::SKIP_DOTS));

			foreach ($iterator as $file) {
				if ($file->isFile() && ++$count >= 5000) {
					break;
				}
			}
		}

		$out[] = ['dir' => $dir, 'exists' => is_dir($path), 'files' => $count];
	}

	return $out;
}

function synchy_is_live_owned_upload_path(string $archive_path, array $owned_dirs): bool
{
	$archive_path = ltrim(wp_normalize_path($archive_path), '/');

	foreach ($owned_dirs as $dir) {
		if (str_starts_with($archive_path, 'uploads/' . trim((string) $dir, '/') . '/')) {
			return true;
		}
	}

	return false;
}

function synchy_is_sync_file_excluded(string $archive_path): bool
{
	$archive_path = ltrim(wp_normalize_path($archive_path), '/');

	if ($archive_path === '') {
		return true;
	}

	if (synchy_is_live_owned_upload_path($archive_path, synchy_get_live_owned_upload_dirs())) {
		return true;
	}

	if (str_starts_with($archive_path, 'plugins/ajcore/') && !synchy_is_ajcore_code_path($archive_path)) {
		return true;
	}

	$protected_plugin_prefixes = [
		'plugins/freesiem-sentinel/',
		'plugins/hostinger/',
		'plugins/hostinger-ai-assistant/',
		'plugins/hostinger-easy-onboarding/',
		'plugins/synchy/',
	];

	if (str_starts_with($archive_path, 'mu-plugins/') && str_contains(basename($archive_path), 'hostinger')) {
		return true;
	}

	if (defined('FREESIEM_SENTINEL_SLUG') && FREESIEM_SENTINEL_SLUG !== '') {
		$protected_plugin_prefixes[] = 'plugins/' . trim((string) FREESIEM_SENTINEL_SLUG, '/') . '/';
	}

	if (defined('FREESIEM_SENTINEL_PLUGIN_BASENAME') && FREESIEM_SENTINEL_PLUGIN_BASENAME !== '') {
		$plugin_root = strtok((string) FREESIEM_SENTINEL_PLUGIN_BASENAME, '/');

		if (is_string($plugin_root) && $plugin_root !== '') {
			$protected_plugin_prefixes[] = 'plugins/' . sanitize_file_name($plugin_root) . '/';
		}
	}

	foreach (array_unique($protected_plugin_prefixes) as $prefix) {
		if ($prefix !== '' && str_starts_with($archive_path, $prefix)) {
			return true;
		}
	}

	$excluded_exact = [
		'wp-config-ddev.php',
		'.DS_Store',
		'Thumbs.db',
		'desktop.ini',
		'plugins/ajcore/.DS_Store',
		'plugins/ajcore/config/synced-settings.json',
		'uploads/ast-block-templates-json/index.html',
	];

	foreach ($excluded_exact as $exact) {
		if ($archive_path === $exact || basename($archive_path) === $exact) {
			return true;
		}
	}

	$excluded_contains = [
		'/.git/',
		'/.github/',
		'/.svn/',
		'/.hg/',
		'/node_modules/',
		'/coverage/',
		'/__MACOSX/',
		'/plugins/ajcore/.git/',
		'/plugins/ajcore/bin/',
		'/plugins/ajcore/releases/',
		'/uploads/synchy-backups/',
		'/uploads/synchy-import/',
		'/uploads/synchy-site-sync/',
	];

	foreach ($excluded_contains as $needle) {
		if (str_contains('/' . $archive_path, $needle)) {
			return true;
		}
	}

	// Each destination profile keeps its own bookkeeping folder under uploads/
	// (synchy-sync/ for profile "a", synchy-sync-b/ for "b", and so on for any
	// additional profile). These are the sync tool's own internal state, not
	// site content, and every sync run rewrites them -- so unless every
	// variant is excluded, whichever ones aren't get reported as perpetually
	// pending changes that a sync can never actually clear.
	if (preg_match('#(?:^|/)uploads/synchy-sync(?:-[^/]+)?/#', '/' . $archive_path)) {
		return true;
	}

	return false;
}

function synchy_collect_sync_file_delta(array $state, array $selected_scope_ids, bool $force_full = false): array
{
	$files = [];
	$total_bytes = 0;
	$baseline_scopes = [];
	$scope_sync_times = isset($state['scope_sync_times']) && is_array($state['scope_sync_times']) ? $state['scope_sync_times'] : [];
	$previous_file_paths = isset($state['file_paths']) && is_array($state['file_paths']) ? $state['file_paths'] : [];
	$current_file_paths = [];
	$deleted_paths = [];
	$excluded_paths = [];
	$excluded_count = 0;

	// An empty scope list means "no file scopes enabled", not "all of them"
	// (synchy_get_sync_file_targets() treats [] as everything).
	$file_targets = $selected_scope_ids === [] ? [] : synchy_get_sync_file_targets($selected_scope_ids);

	foreach ($file_targets as $target) {
		$scope_id = (string) ($target['scope_id'] ?? '');
		$scope_last_sync_time = max(0, (int) ($scope_sync_times[$scope_id] ?? 0));
		$previous_scope_paths = array_values(
			array_filter(
				array_unique(array_map('strval', (array) ($previous_file_paths[$scope_id] ?? []))),
				static fn(string $path): bool => $path !== '' && !synchy_is_sync_file_excluded($path)
			)
		);
		$previous_scope_path_lookup = array_fill_keys($previous_scope_paths, true);

		if (($force_full || $scope_last_sync_time <= 0) && $scope_id !== '') {
			$baseline_scopes[$scope_id] = true;
		}

		$base_path = wp_normalize_path((string) $target['path']);
		$archive_prefix = trim((string) $target['archive_prefix'], '/');
		$iterator = new RecursiveIteratorIterator(
			new RecursiveDirectoryIterator($base_path, FilesystemIterator::SKIP_DOTS),
			RecursiveIteratorIterator::SELF_FIRST
		);

		foreach ($iterator as $item) {
			if (!$item->isFile()) {
				continue;
			}

			$absolute_path = wp_normalize_path($item->getPathname());
			$relative_path = ltrim(substr($absolute_path, strlen($base_path)), '/');
			$archive_path = $archive_prefix . '/' . $relative_path;

			if (synchy_is_sync_file_excluded($archive_path)) {
				$excluded_count++;

				if (count($excluded_paths) < 80) {
					$excluded_paths[] = $archive_path;
				}

				continue;
			}

			if ($scope_id !== '') {
				$current_file_paths[$scope_id][] = $archive_path;
			}

			$mtime = (int) $item->getMTime();

			if (!$force_full && $scope_last_sync_time > 0 && $mtime <= $scope_last_sync_time && isset($previous_scope_path_lookup[$archive_path])) {
				continue;
			}

			$size = (int) $item->getSize();

			$files[] = [
				'scope_id' => $scope_id,
				'absolute_path' => $absolute_path,
				'archive_path' => $archive_path,
				'size' => $size,
				'mtime' => $mtime,
			];

			$total_bytes += $size;
		}

		$current_scope_paths = array_values(array_unique(array_map('strval', (array) ($current_file_paths[$scope_id] ?? []))));
		sort($current_scope_paths);
		$current_file_paths[$scope_id] = $current_scope_paths;

		// Deletion diffing must run on Full Sync too, not just incremental Push -- it only ever
		// compares against this scope's own previously-synced file list (never touches anything
		// on the destination that Synchy didn't put there itself), so there's no extra risk in
		// running it here; skipping it just meant Full Sync could never remove a file that was
		// deleted locally, which contradicts what "Full Sync" implies to anyone using it.
		if ($scope_last_sync_time > 0 && $previous_scope_paths !== []) {
			$deleted_scope_paths = array_values(array_diff($previous_scope_paths, $current_scope_paths));

			if ($deleted_scope_paths !== []) {
				sort($deleted_scope_paths);
				$deleted_paths[$scope_id] = $deleted_scope_paths;
			}
		}
	}

	usort(
		$files,
		static fn(array $left, array $right): int => strcmp((string) $left['archive_path'], (string) $right['archive_path'])
	);

	return [
		'mode' => $baseline_scopes !== [] ? 'baseline' : 'delta',
		'files' => $files,
		'count' => count($files),
		'bytes' => $total_bytes,
		'baseline_scopes' => array_keys($baseline_scopes),
		'selected_scopes' => array_values($selected_scope_ids),
		'current_file_paths' => $current_file_paths,
		'deleted_paths' => $deleted_paths,
		'excluded_paths' => array_values(array_unique($excluded_paths)),
		'excluded_count' => $excluded_count,
	];
}

function synchy_get_sync_current_file_paths_by_scope(array $selected_scope_ids): array
{
	$delta = synchy_collect_sync_file_delta(
		[
			'scope_sync_times' => [],
			'file_paths' => [],
		],
		$selected_scope_ids,
		true
	);

	return (array) ($delta['current_file_paths'] ?? []);
}

function synchy_should_sync_option_name(string $option_name): bool
{
	if ($option_name === '') {
		return false;
	}

	if (preg_match('/^(_site)?_transient(_timeout)?_/', $option_name) || str_contains($option_name, '_transient_') || str_contains($option_name, '_transient_timeout_')) {
		return false;
	}

	if (preg_match('/(^|_)db_version$/', $option_name) || preg_match('/(^|_)current_version$/', $option_name)) {
		return false;
	}

	if (in_array($option_name, synchy_get_ajcore_protected_option_names(), true) || synchy_is_ajcore_owned_option($option_name)) {
		return false;
	}

	$excluded = [
		'home',
		'siteurl',
		// The site's real point of contact for password resets, comment moderation, and every
		// other WP-generated notification -- same reasoning as home/siteurl: this identifies
		// *this* site, not the content, and every site must keep its own regardless of scope.
		'admin_email',
		'new_admin_email',
		'admin_email_lifespan',
		'auto_plugin_theme_update_emails',
		'auto_update_core_dev',
		'auto_update_core_major',
		'auto_update_core_minor',
		'cron',
		'db_version',
		'finished_updating_comment_type',
		'fresh_site',
		'initial_db_version',
		'can_compress_scripts',
		'db_upgraded',
		'elementor_log',
		'recently_edited',
		'recently_activated',
		'uninstall_plugins',
		'uagb_asset_version',
		'__uagb_asset_version',
		'wp_force_deactivated_plugins',
		'fs_active_plugins',
		'action_scheduler_migration_status',
		'wcstripe_cache_live_account_data',
		SYNCHY_EXPORT_OPTIONS,
		SYNCHY_LAST_EXPORT_OPTION,
		SYNCHY_EXPORT_JOB_OPTION,
		SYNCHY_IMPORT_OPTIONS,
		SYNCHY_IMPORT_RESULT_OPTION,
		'ajforms_last_portal_db_error',
		// Plugin version markers: the destination runs its own upgrade routines.
		'ajforms_version',
		'googlesitekit_version',
	];

	foreach (synchy_get_site_sync_profile_ids() as $profile_id) {
		foreach ([SYNCHY_SITE_SYNC_OPTIONS, SYNCHY_SITE_SYNC_JOB_OPTION, SYNCHY_SYNC_STATUS_OPTION, SYNCHY_SYNC_JOB_OPTION, SYNCHY_SYNC_LAST_TIME_OPTION] as $base) {
			$excluded[] = synchy_site_sync_option_key($base, $profile_id);
		}
	}

	if (in_array($option_name, $excluded, true)) {
		return false;
	}

	$excluded_prefixes = [
		'action_scheduler_lock_',
		'action_scheduler_',
		'amplitude_',
		'ast_block_templates_',
		'ast-block-templates-',
		'ast_skip_',
		'astra-sites-',
		'astra_partials_',
		'astra_usage_',
		'bsf_',
		'cozmos_',
		'course_',
		'cp-',
		'cp_',
		'freesiem_sentinel_',
		'hostinger_',
		'is_beta_enable_rollback_',
		'llms_',
		'lifterlms_',
		'litespeed.admin_',
		'mo_firebase_',
		'nps-survey-',
		'schema-ActionScheduler_',
		'spectra_',
		'srfm_',
		'sureforms_',
		'tawkto-',
		'uagb_',
		'wcstripe_cache_',
		'fs_',
		'wp_formy_',
		'wp_notes_',
		'wpmdr_',
		'wpforms_activation_',
		'wpforms_version',
		'wppb_',
		'zip_ai_',
		'ajcore_portal_',
		'ajcore_customer_portal_',
		// Per-environment dial-home attempt/result logs and one-time seed markers.
		'freesiem_dial_home_',
		'ajcore_seeded_',
		// Local cron bookkeeping and the connected-sites cache (lists this environment's own domains/UUIDs).
		'ajcore_local_',
		'ajcore_connected_sites_',
		// Site Kit by Google: connection state (connected proxy URL, credentials, site ID) is bound
		// to each environment's URL. Syncing it makes the destination show "URL of your site has changed".
		'googlesitekit_',
	];

	foreach ($excluded_prefixes as $prefix) {
		if (str_starts_with($option_name, $prefix)) {
			return false;
		}
	}

	if (str_starts_with($option_name, 'synchy_') || str_starts_with($option_name, 'syncy_')) {
		return false;
	}

	return true;
}

function synchy_should_sync_option_value($option_value): bool
{
	$value = is_scalar($option_value) || $option_value === null ? (string) $option_value : maybe_serialize($option_value);

	if ($value === '') {
		return true;
	}

	return !preg_match('/(^|[;:{])O:\d+:"[^"]+":/', $value);
}

function synchy_should_sync_option_row(array $row): bool
{
	return synchy_should_sync_option_name((string) ($row['option_name'] ?? ''))
		&& synchy_should_sync_option_value($row['option_value'] ?? '');
}

function synchy_get_sync_row_key(array $row, array $key_columns): string
{
	$parts = [];

	foreach ($key_columns as $column) {
		$parts[] = isset($row[$column]) ? (string) $row[$column] : '';
	}

	return implode(':', $parts);
}

function synchy_hash_sync_row(array $row): string
{
	ksort($row);

	return md5((string) wp_json_encode($row, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
}

function synchy_build_sync_table_fingerprints(array $rows, array $key_columns): array
{
	$fingerprints = [];

	foreach ($rows as $row) {
		$key = synchy_get_sync_row_key($row, $key_columns);

		if ($key === '') {
			continue;
		}

		$fingerprints[$key] = synchy_hash_sync_row($row);
	}

	return $fingerprints;
}

function synchy_get_sync_table_specs(): array
{
	global $wpdb;

	return array_merge([
		$wpdb->posts => [
			'key_columns' => ['ID'],
		],
		$wpdb->postmeta => [
			'key_columns' => ['meta_id'],
		],
		$wpdb->options => [
			'key_columns' => ['option_name'],
			'select_columns' => ['option_name', 'option_value', 'autoload'],
			'update_columns' => ['option_value', 'autoload'],
		],
		$wpdb->terms => [
			'key_columns' => ['term_id'],
		],
		$wpdb->term_taxonomy => [
			'key_columns' => ['term_taxonomy_id'],
		],
		$wpdb->term_relationships => [
			'key_columns' => ['object_id', 'term_taxonomy_id'],
			'update_columns' => ['term_order'],
		],
	], synchy_get_form_plugin_sync_table_specs());
}

function synchy_fetch_all_rows_from_table(string $table, array $columns = []): array
{
	global $wpdb;

	$select = $columns === []
		? '*'
		: implode(', ', array_map(static fn(string $column): string => '`' . str_replace('`', '``', $column) . '`', $columns));

	$rows = $wpdb->get_results('SELECT ' . $select . ' FROM `' . str_replace('`', '``', $table) . '`', ARRAY_A);

	return is_array($rows) ? array_values($rows) : [];
}

function synchy_fetch_rows_by_ids(string $table, string $column, array $ids, array $columns = []): array
{
	global $wpdb;

	if ($ids === []) {
		return [];
	}

	$rows = [];
	$select = $columns === []
		? '*'
		: implode(', ', array_map(static fn(string $name): string => '`' . str_replace('`', '``', $name) . '`', $columns));

	foreach (array_chunk(array_values(array_unique($ids)), 250) as $chunk) {
		$placeholders = implode(', ', array_fill(0, count($chunk), '%s'));
		$sql = $wpdb->prepare(
			'SELECT ' . $select . ' FROM `' . str_replace('`', '``', $table) . '` WHERE `' . str_replace('`', '``', $column) . '` IN (' . $placeholders . ')',
			$chunk
		);

		$chunk_rows = $wpdb->get_results($sql, ARRAY_A);

		if (is_array($chunk_rows)) {
			$rows = array_merge($rows, array_values($chunk_rows));
		}
	}

	return $rows;
}

function synchy_get_nav_menu_item_post_ids(): array
{
	global $wpdb;

	$ids = $wpdb->get_col(
		$wpdb->prepare(
			'SELECT `ID` FROM `' . str_replace('`', '``', $wpdb->posts) . '` WHERE `post_type` = %s',
			'nav_menu_item'
		)
	);

	return is_array($ids) ? array_values(array_map('intval', $ids)) : [];
}

function synchy_get_nav_menu_taxonomy_scope_ids(): array
{
	global $wpdb;

	$rows = $wpdb->get_results(
		$wpdb->prepare(
			'SELECT `term_id`, `term_taxonomy_id` FROM `' . str_replace('`', '``', $wpdb->term_taxonomy) . '` WHERE `taxonomy` = %s',
			'nav_menu'
		),
		ARRAY_A
	);

	$term_ids = [];
	$term_taxonomy_ids = [];

	foreach ((array) $rows as $row) {
		if (!is_array($row)) {
			continue;
		}

		$term_ids[] = (int) ($row['term_id'] ?? 0);
		$term_taxonomy_ids[] = (int) ($row['term_taxonomy_id'] ?? 0);
	}

	return [
		'term_ids' => array_values(array_unique(array_filter($term_ids))),
		'term_taxonomy_ids' => array_values(array_unique(array_filter($term_taxonomy_ids))),
	];
}

/**
 * Scans a set of wp_options rows (typically an "Options" scope delta) for a nav_menu_locations
 * mapping and returns every menu term_id it references. Checks both the standalone
 * `nav_menu_locations` option (classic themes) and every `theme_mods_{stylesheet}` row, since
 * block/FSE-adjacent themes store the same location=>term_id mapping as just one key inside that
 * single serialized array alongside everything else the theme keeps via
 * set_theme_mod()/get_theme_mod() -- footer widths, brand colors, whatever. Editing any one of
 * those unrelated keys re-syncs the whole row, dragging nav_menu_locations along even though no
 * menu location was actually touched.
 */
function synchy_get_nav_menu_location_term_ids_from_option_rows(array $option_rows): array
{
	$term_ids = [];

	foreach ($option_rows as $row) {
		if (!is_array($row)) {
			continue;
		}

		$option_name = (string) ($row['option_name'] ?? '');

		if ($option_name !== 'nav_menu_locations' && !str_starts_with($option_name, 'theme_mods_')) {
			continue;
		}

		$value = maybe_unserialize($row['option_value'] ?? '');
		$locations = $option_name === 'nav_menu_locations'
			? $value
			: (is_array($value) ? ($value['nav_menu_locations'] ?? null) : null);

		if (!is_array($locations)) {
			continue;
		}

		foreach ($locations as $term_id) {
			$term_id = (int) $term_id;

			if ($term_id > 0) {
				$term_ids[] = $term_id;
			}
		}
	}

	return array_values(array_unique($term_ids));
}

/**
 * Forces the complete current terms/term_taxonomy/term_relationships/posts/postmeta needed to
 * render the given nav_menu term_ids into $tables, merging with whatever those tables already
 * hold (e.g. a normal db_taxonomies delta) rather than clobbering it.
 *
 * Exists so that when nav_menu_locations changes purely as a side effect of an unrelated
 * theme_mods_* edit -- with "Taxonomies" not even selected for this sync -- the destination still
 * receives everything synchy_repair_synced_nav_menus() needs to remap the location to the right
 * menu over there. Without this, the destination has no way to know what source term_id 26 (say)
 * even was: nav_menu_locations silently starts pointing at whatever term_id 26 happens to mean
 * locally (often nothing), and the repair pass has no terms/term_taxonomy rows to match a menu
 * slug against, so it can't fix what it can't see.
 *
 * Returns the number of rows newly added across all five tables, for the caller's total_rows tally.
 */
function synchy_force_nav_menu_snapshot_for_term_ids(array &$tables, array $specs, array $term_ids): int
{
	global $wpdb;

	if ($term_ids === []) {
		return 0;
	}

	$terms = synchy_fetch_rows_by_ids($wpdb->terms, 'term_id', $term_ids);

	$term_taxonomy = array_values(array_filter(
		synchy_fetch_rows_by_ids($wpdb->term_taxonomy, 'term_id', $term_ids),
		static fn(array $row): bool => (string) ($row['taxonomy'] ?? '') === 'nav_menu'
	));

	$term_taxonomy_ids = array_values(array_unique(array_map(
		static fn(array $row): int => (int) ($row['term_taxonomy_id'] ?? 0),
		$term_taxonomy
	)));

	$term_relationships = synchy_fetch_rows_by_ids($wpdb->term_relationships, 'term_taxonomy_id', $term_taxonomy_ids);

	$menu_item_ids = array_values(array_unique(array_map(
		static fn(array $row): int => (int) ($row['object_id'] ?? 0),
		$term_relationships
	)));

	$posts = array_values(array_filter(
		synchy_fetch_rows_by_ids($wpdb->posts, 'ID', $menu_item_ids),
		static fn(array $row): bool => (string) ($row['post_type'] ?? '') === 'nav_menu_item'
	));

	$postmeta = synchy_fetch_rows_by_ids($wpdb->postmeta, 'post_id', $menu_item_ids);

	$forced = [
		$wpdb->terms => $terms,
		$wpdb->term_taxonomy => $term_taxonomy,
		$wpdb->term_relationships => $term_relationships,
		$wpdb->posts => $posts,
		$wpdb->postmeta => $postmeta,
	];

	$added = 0;

	foreach ($forced as $table => $rows) {
		if ($rows === [] || !isset($specs[$table])) {
			continue;
		}

		$key_columns = $specs[$table]['key_columns'];
		$existing_rows = array_values(array_filter((array) ($tables[$table]['rows'] ?? []), 'is_array'));
		$existing_keys = array_flip(array_map(
			static fn(array $row): string => synchy_get_sync_row_key($row, $key_columns),
			$existing_rows
		));

		$merged = $existing_rows;

		foreach ($rows as $row) {
			$key = synchy_get_sync_row_key($row, $key_columns);

			if (isset($existing_keys[$key])) {
				continue;
			}

			$merged[] = $row;
			$existing_keys[$key] = true;
			$added++;
		}

		$tables[$table] = [
			'scope_id' => (string) ($tables[$table]['scope_id'] ?? 'db_options'),
			'key_columns' => $key_columns,
			'rows' => $merged,
			'row_ids' => array_map(
				static fn(array $row): string => synchy_get_sync_row_key($row, $key_columns),
				$merged
			),
			'update_columns' => $specs[$table]['update_columns'] ?? [],
		];
	}

	return $added;
}

function synchy_merge_forced_nav_menu_sync_rows(string $table, array $all_rows, array $delta_rows, array $key_columns, array $nav_menu_scope): array
{
	global $wpdb;

	if ($table === $wpdb->term_taxonomy) {
		$forced_rows = array_filter($all_rows, static fn(array $row): bool => (string) ($row['taxonomy'] ?? '') === 'nav_menu');
	} elseif ($table === $wpdb->term_relationships) {
		$tt_ids = (array) ($nav_menu_scope['term_taxonomy_ids'] ?? []);
		$forced_rows = $tt_ids === [] ? [] : array_filter($all_rows, static fn(array $row): bool => in_array((int) ($row['term_taxonomy_id'] ?? 0), $tt_ids, true));
	} elseif ($table === $wpdb->terms) {
		$term_ids = (array) ($nav_menu_scope['term_ids'] ?? []);
		$forced_rows = $term_ids === [] ? [] : array_filter($all_rows, static fn(array $row): bool => in_array((int) ($row['term_id'] ?? 0), $term_ids, true));
	} else {
		return $delta_rows;
	}

	if ($forced_rows === []) {
		return $delta_rows;
	}

	$merged = [];

	foreach ($delta_rows as $row) {
		if (is_array($row)) {
			$merged[synchy_get_sync_row_key($row, $key_columns)] = $row;
		}
	}

	foreach ($forced_rows as $row) {
		$merged[synchy_get_sync_row_key($row, $key_columns)] = $row;
	}

	return array_values($merged);
}

/**
 * Rule A: a customer / S3 file is an attachment whose ID appears in aj_portal_files.attachment_id
 * or aj_storage_objects.attachment_id on THIS site. Never "ID >= 1e9": after a site's first
 * customer upload its AUTO_INCREMENT jumps into that range, so ordinary blog posts and images get
 * high IDs too and must keep syncing. Returns the customer-file IDs (all of them, or only those
 * among $only_ids).
 */
function synchy_get_customer_file_ids(array $only_ids = []): array
{
	global $wpdb;

	$found = [];
	$only = array_map('intval', $only_ids);
	$collect = static function (array $ids) use (&$found, $only): void {
		foreach ($ids as $id) {
			$id = (int) $id;

			if ($id > 0 && ($only === [] || in_array($id, $only, true))) {
				$found[$id] = true;
			}
		}
	};

	// 1. Table membership (works with or without AJ Core loaded on this request).
	foreach (['aj_portal_files', 'aj_storage_objects'] as $suffix) {
		$table = $wpdb->prefix . $suffix;

		if ($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($table))) !== $table) {
			continue;
		}

		if ($only === []) {
			$collect((array) $wpdb->get_col('SELECT DISTINCT `attachment_id` FROM `' . str_replace('`', '``', $table) . '` WHERE `attachment_id` > 0'));
		} else {
			foreach (array_chunk($only, 500) as $chunk) {
				$placeholders = implode(', ', array_fill(0, count($chunk), '%d'));
				$collect((array) $wpdb->get_col($wpdb->prepare('SELECT DISTINCT `attachment_id` FROM `' . str_replace('`', '``', $table) . '` WHERE `attachment_id` IN (' . $placeholders . ')', $chunk)));
			}
		}
	}

	// 2. AJ Core's explicit marker: postmeta written when the customer attachment is created.
	foreach (synchy_get_protected_postmeta_keys() as $meta_key) {
		$collect((array) $wpdb->get_col($wpdb->prepare("SELECT `post_id` FROM `{$wpdb->postmeta}` WHERE `meta_key` = %s", $meta_key)));
	}

	// 3. AJ Core's own answer and anything else that declares customer files through its filter.
	$known = array_keys($found);

	if (class_exists('AJCore_Customer_Files') && method_exists('AJCore_Customer_Files', 'ids')) {
		$collect((array) AJCore_Customer_Files::ids());
	}

	$collect((array) apply_filters('ajcore_customer_file_ids', $known));

	return array_keys($found);
}

/**
 * Post meta keys that mark live-owned records. They are never sent, never pruned and never written
 * by a Sync: the flag must only ever be set by the site that owns the file.
 */
function synchy_get_protected_postmeta_keys(): array
{
	return array_values(array_unique(array_map('strval', (array) apply_filters('synchy_protected_postmeta_keys', ['_ajcore_customer_file']))));
}

/**
 * Pure rule check (E1, E3, E4, E5), free of database calls so it can be tested with plain arrays.
 * Returns human-readable violations; empty means the push may proceed.
 *  - $incoming_posts: [ID => ['post_type', 'post_mime_type', 'guid_key']]
 *  - $incoming_child_ids: post IDs that incoming postmeta / term-link rows would be written to
 *  - $live_customer_ids: this site's customer-file IDs (table membership, never an ID range)
 *  - $live_attachments: [ID => ['mime', 'guid_key']] of this site's attachments at those IDs
 *  - $manifest_tables: [table => row count] the package says it will write
 *  - $protected_option_names: option names in the package that this site owns (E3)
 *  - $incoming_terms / $live_terms: [term_id => ['name', 'slug']]
 *  - $incoming_meta_keys / $protected_meta_keys: post meta keys in the package vs keys only the owner may set
 *
 * E4 identity: an attachment that is the SAME record (same upload path/guid) may change type -- a
 * file replaced by a PNG-to-JPEG re-upload keeps its ID, guid and place in content, and its new
 * metadata arrives with the post and postmeta rows. A DIFFERENT record (different guid) landing on
 * an ID that holds an attachment of another type is a collision and stops the push.
 */
function synchy_evaluate_customer_file_rules(array $incoming_posts, array $incoming_child_ids, array $live_customer_ids, array $live_attachments, array $manifest_tables, array $protected_option_names, array $incoming_terms = [], array $live_terms = [], array $incoming_meta_keys = [], array $protected_meta_keys = []): array
{
	$violations = [];
	$customer = array_flip(array_map('intval', $live_customer_ids));

	foreach ($incoming_posts as $id => $row) {
		$id = (int) $id;

		if (isset($customer[$id])) {
			$violations[] = sprintf('row for post ID %d would be written over this site\'s customer file (rule E1)', $id);
			continue;
		}

		if (!isset($live_attachments[$id]) || (string) ($row['post_type'] ?? '') !== 'attachment') {
			continue;
		}

		$live = $live_attachments[$id];
		$same_record = (string) ($live['guid_key'] ?? '') !== '' && (string) ($live['guid_key'] ?? '') === (string) ($row['guid_key'] ?? '');
		$mime_changed = strtolower((string) ($live['mime'] ?? '')) !== strtolower((string) ($row['post_mime_type'] ?? ''));

		if ($mime_changed && !$same_record) {
			$violations[] = sprintf('attachment ID %d is a different %s file here; the package carries a different record of type %s (rule E4)', $id, (string) ($live['mime'] ?? ''), (string) ($row['post_mime_type'] ?? ''));
		}
	}

	foreach (array_unique(array_map('intval', $incoming_child_ids)) as $id) {
		if (isset($customer[$id]) && !isset($incoming_posts[$id])) {
			$violations[] = sprintf('post meta or term links would be written to customer file ID %d (rule E1)', $id);
		}
	}

	foreach ($manifest_tables as $table => $row_count) {
		foreach (['aj_portal_files', 'aj_portal_file_users', 'aj_portal_file_tags', 'aj_storage_objects'] as $suffix) {
			if ((int) $row_count > 0 && str_ends_with((string) $table, $suffix)) {
				$violations[] = sprintf('package would change protected table %s (rule E3)', (string) $table);
			}
		}
	}

	foreach ($protected_option_names as $name) {
		$violations[] = sprintf('package would change option %s, which this site owns (rule E3)', (string) $name);
	}

	foreach (array_unique(array_intersect(array_map('strval', $incoming_meta_keys), array_map('strval', $protected_meta_keys))) as $key) {
		$violations[] = sprintf('package would write post meta %s, which marks live-owned records (rule E3)', $key);
	}

	foreach ($incoming_terms as $term_id => $term) {
		if (isset($live_terms[$term_id]) && (string) $live_terms[$term_id]['slug'] !== (string) $term['slug'] && (string) $live_terms[$term_id]['name'] !== (string) $term['name']) {
			$violations[] = sprintf('term ID %d is "%s" here but the package carries a different term "%s" (rule E5)', (int) $term_id, (string) $live_terms[$term_id]['name'], (string) $term['name']);
		}
	}

	return $violations;
}

/** Stable identity of an attachment across sites: its guid path, ignoring the domain. */
function synchy_guid_identity_key(string $guid): string
{
	$path = (string) wp_parse_url($guid, PHP_URL_PATH);
	$query = (string) wp_parse_url($guid, PHP_URL_QUERY);

	return $path . ($query !== '' ? '?' . $query : '');
}

/** Destination-side wrapper: gathers this site's data and runs the pure rule check. */
function synchy_find_customer_file_violations(array $prepared_tables, array $manifest): array
{
	global $wpdb;

	$incoming_posts = [];

	foreach ((array) ($prepared_tables[$wpdb->posts]['rows'] ?? []) as $row) {
		if (is_array($row) && (int) ($row['ID'] ?? 0) > 0) {
			$incoming_posts[(int) $row['ID']] = [
				'post_type' => (string) ($row['post_type'] ?? ''),
				'post_mime_type' => (string) ($row['post_mime_type'] ?? ''),
				'guid_key' => synchy_guid_identity_key((string) ($row['guid'] ?? '')),
			];
		}
	}

	$child_ids = [];
	$meta_keys = [];

	foreach ((array) ($prepared_tables[$wpdb->postmeta]['rows'] ?? []) as $row) {
		$child_ids[] = (int) ($row['post_id'] ?? 0);
		$meta_keys[] = (string) ($row['meta_key'] ?? '');
	}

	foreach ((array) ($prepared_tables[$wpdb->term_relationships]['rows'] ?? []) as $row) {
		$child_ids[] = (int) ($row['object_id'] ?? 0);
	}

	$candidate_ids = array_values(array_unique(array_merge(array_keys($incoming_posts), $child_ids)));
	$live_customer_ids = synchy_get_customer_file_ids(array_filter($candidate_ids));
	$live_attachments = [];

	foreach (array_chunk(array_keys($incoming_posts), 250) as $chunk) {
		foreach (synchy_fetch_rows_by_ids($wpdb->posts, 'ID', $chunk, ['ID', 'post_type', 'post_mime_type', 'guid']) as $existing) {
			if ((string) $existing['post_type'] === 'attachment') {
				$live_attachments[(int) $existing['ID']] = ['mime' => (string) $existing['post_mime_type'], 'guid_key' => synchy_guid_identity_key((string) $existing['guid'])];
			}
		}
	}

	$tables = [];

	foreach ((array) ($manifest['database']['tables'] ?? []) as $table => $data) {
		$tables[(string) $table] = is_array($data) ? count((array) ($data['rows'] ?? [])) : 0;
	}

	$protected_options = [];

	foreach ((array) synchy_get_manifest_table_rows_by_suffix($manifest, 'options') as $row) {
		$name = (string) ($row['option_name'] ?? '');

		if ($name !== '' && (in_array($name, synchy_get_ajcore_protected_option_names(), true) || synchy_is_ajcore_owned_option($name))) {
			$protected_options[] = $name;
		}
	}

	$incoming_terms = [];

	foreach ((array) ($prepared_tables[$wpdb->terms]['rows'] ?? []) as $row) {
		if (is_array($row) && (int) ($row['term_id'] ?? 0) > 0) {
			$incoming_terms[(int) $row['term_id']] = ['name' => (string) ($row['name'] ?? ''), 'slug' => (string) ($row['slug'] ?? '')];
		}
	}

	$live_terms = [];

	foreach (array_chunk(array_keys($incoming_terms), 250) as $chunk) {
		foreach (synchy_fetch_rows_by_ids($wpdb->terms, 'term_id', $chunk, ['term_id', 'name', 'slug']) as $existing) {
			$live_terms[(int) $existing['term_id']] = ['name' => (string) $existing['name'], 'slug' => (string) $existing['slug']];
		}
	}

	return synchy_evaluate_customer_file_rules($incoming_posts, $child_ids, $live_customer_ids, $live_attachments, $tables, $protected_options, $incoming_terms, $live_terms, $meta_keys, synchy_get_protected_postmeta_keys());
}

/** Source-side E2 check: IDs in the outgoing tables that are customer files on THIS site. */
function synchy_find_customer_files_in_payload(array $tables): array
{
	global $wpdb;

	$ids = [];

	foreach ((array) ($tables[$wpdb->posts]['rows'] ?? []) as $row) {
		$ids[] = (int) ($row['ID'] ?? 0);
	}

	foreach ((array) ($tables[$wpdb->postmeta]['rows'] ?? []) as $row) {
		$ids[] = (int) ($row['post_id'] ?? 0);
	}

	foreach ((array) ($tables[$wpdb->term_relationships]['rows'] ?? []) as $row) {
		$ids[] = (int) ($row['object_id'] ?? 0);
	}

	$ids = array_values(array_unique(array_filter($ids)));

	return $ids === [] ? [] : synchy_get_customer_file_ids($ids);
}

/**
 * Post ID ownership (rules E6, E7). Sync writes posts by raw ID, so the two sites must never create
 * the same IDs. MySQL keeps wp_posts' AUTO_INCREMENT above the highest ID in the table, so ONE
 * row written at a high ID drags every later post, revision and upload on that site up after it.
 * That is how ncllc's DDEV blog content (1.5e9+, after AJ Core renumbered 4 test customer files)
 * moved live's counter into DDEV's range in Nov 2026, and live's next customer PDF then took an
 * ID DDEV reused for a page revision.
 *
 * Model: the site that receives pushes (live) declares a floor with
 *   wp option update synchy_post_id_floor 3000000000
 * and raises its own counter to it once (ALTER TABLE wp_posts AUTO_INCREMENT = <floor>). Every
 * ID it creates is then >= floor; every ID the pushing site creates stays below. Synchy options
 * are never synced, so each site keeps its own value.
 *
 *  E6a floor declared, but this site's counter is below it: separation not in effect yet.
 *  E6b an incoming row is at/above this site's floor: it belongs to this site's own range.
 *  E6c a NEW incoming row would push this site's counter up by more than $max_jump at once.
 *  E7  an incoming row lands on an ID that holds a different record here (other post type, or a
 *      revision of another parent / time -- revisions never change, so same ID + different
 *      post_date means two different revisions). Attachments are E4's job.
 *
 * Pure: $incoming / $existing are [ID => ['post_type', 'post_date', 'post_parent']].
 */
function synchy_evaluate_post_id_rules(array $incoming, array $existing, int $counter, int $floor, int $max_jump = 1000000): array
{
	$violations = [];
	$hits = ['E6b' => [], 'E6c' => [], 'E7' => []];

	if ($floor > 0 && $counter > 0 && $counter < $floor) {
		$violations[] = sprintf('this site declares post ID floor %d but its wp_posts counter is %d, so it still creates IDs in the other site\'s range; raise the counter first (rule E6a)', $floor, $counter);
	}

	foreach ($incoming as $id => $row) {
		$id = (int) $id;

		if ($floor > 0 && $id >= $floor) {
			$hits['E6b'][] = $id;
			continue;
		}

		if (!isset($existing[$id])) {
			if ($counter > 0 && $id >= $counter && ($id - $counter) > $max_jump) {
				$hits['E6c'][] = $id;
			}
			continue;
		}

		$here = $existing[$id];
		$type_in = (string) ($row['post_type'] ?? '');
		$type_here = (string) ($here['post_type'] ?? '');

		if ($type_in === 'attachment' || $type_here === 'attachment') {
			continue;
		}

		if ($type_in !== $type_here) {
			$hits['E7'][] = $id;
			continue;
		}

		if ($type_in === 'revision' && ((int) ($row['post_parent'] ?? 0) !== (int) ($here['post_parent'] ?? 0) || (string) ($row['post_date'] ?? '') !== (string) ($here['post_date'] ?? ''))) {
			$hits['E7'][] = $id;
		}
	}

	$list = static fn(array $ids): string => implode(', ', array_slice($ids, 0, 5)) . (count($ids) > 5 ? ', ...' : '');

	if ($hits['E6b'] !== []) {
		$violations[] = sprintf('%d post row(s) at or above this site\'s ID floor %d, which only this site may create (IDs %s) (rule E6b)', count($hits['E6b']), $floor, $list($hits['E6b']));
	}

	if ($hits['E6c'] !== []) {
		$violations[] = sprintf('%d new post row(s) would jump this site\'s ID counter from %d to %d+, into the other site\'s range (IDs %s) (rule E6c)', count($hits['E6c']), $counter, max($hits['E6c']) + 1, $list($hits['E6c']));
	}

	if ($hits['E7'] !== []) {
		$violations[] = sprintf('%d post row(s) would overwrite a different record at the same ID on this site (IDs %s) (rule E7)', count($hits['E7']), $list($hits['E7']));
	}

	return $violations;
}

/**
 * The same ownership rules for the other tables Sync writes by a raw numeric ID: terms,
 * term_taxonomy and form definitions (form entries/leads are protected and never sent).
 *  E6a/E6b/E6c as for posts, judged against THIS table's counter. E6a only fires for a table the
 *      package actually writes, so a site raises each counter once, when it first matters.
 *  E8  an incoming row lands on an ID that holds a different record here. $incoming / $existing
 *      are [id => identity|null]; null = no reliable identity (terms: E5 compares name/slug).
 */
function synchy_evaluate_table_id_rules(string $table, array $incoming, array $existing, int $counter, int $floor, int $max_jump = 1000000): array
{
	if ($incoming === []) {
		return [];
	}

	$violations = [];
	$hits = ['E6b' => [], 'E6c' => [], 'E8' => []];

	if ($floor > 0 && $counter > 0 && $counter < $floor) {
		$violations[] = sprintf('this site declares ID floor %d but %s\'s counter is %d, so it still creates IDs the other site uses; raise it first (rule E6a)', $floor, $table, $counter);
	}

	foreach ($incoming as $id => $identity) {
		$id = (int) $id;

		if ($floor > 0 && $id >= $floor) {
			$hits['E6b'][] = $id;
		} elseif (!array_key_exists($id, $existing)) {
			if ($counter > 0 && $id >= $counter && ($id - $counter) > $max_jump) {
				$hits['E6c'][] = $id;
			}
		} elseif ($identity !== null && $existing[$id] !== null && (string) $identity !== (string) $existing[$id]) {
			$hits['E8'][] = $id;
		}
	}

	$list = static fn(array $ids): string => implode(', ', array_slice($ids, 0, 5)) . (count($ids) > 5 ? ', ...' : '');

	if ($hits['E6b'] !== []) {
		$violations[] = sprintf('%d %s row(s) at or above this site\'s ID floor %d (IDs %s) (rule E6b)', count($hits['E6b']), $table, $floor, $list($hits['E6b']));
	}

	if ($hits['E6c'] !== []) {
		$violations[] = sprintf('%d new %s row(s) would jump its counter from %d to %d+ (IDs %s) (rule E6c)', count($hits['E6c']), $table, $counter, max($hits['E6c']) + 1, $list($hits['E6c']));
	}

	if ($hits['E8'] !== []) {
		$violations[] = sprintf('%d %s row(s) would overwrite a different record at the same ID on this site (IDs %s) (rule E8)', count($hits['E8']), $table, $list($hits['E8']));
	}

	return $violations;
}

/**
 * This site's declared ID floor (0 = none), applied to posts and every other ID-keyed table Sync
 * writes. Option name kept from the posts-only version. Never synced: synchy_* options stay per
 * site. Per-table override: filter synchy_table_id_floor ($floor, $table); 0 turns it off.
 */
function synchy_get_post_id_floor(): int
{
	return max(0, (int) apply_filters('synchy_post_id_floor', (int) get_option('synchy_post_id_floor', 0)));
}

function synchy_get_table_id_floor(string $table): int
{
	return max(0, (int) apply_filters('synchy_table_id_floor', synchy_get_post_id_floor(), $table));
}

/** Next ID $table will hand out (never below MAX($column) + 1). */
function synchy_get_table_id_counter(string $table, string $column): int
{
	global $wpdb;

	// MySQL 8 caches information_schema.AUTO_INCREMENT for up to a day; MariaDB has no such setting.
	$suppress = $wpdb->suppress_errors(true);
	$wpdb->query('SET SESSION information_schema_stats_expiry = 0');
	$wpdb->suppress_errors($suppress);

	$auto = (int) $wpdb->get_var($wpdb->prepare('SELECT AUTO_INCREMENT FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s', $table));
	$max = (int) $wpdb->get_var('SELECT MAX(`' . str_replace('`', '``', $column) . '`) FROM `' . str_replace('`', '``', $table) . '`'); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared

	return max($auto, $max + 1);
}

function synchy_get_post_id_counter(): int
{
	global $wpdb;

	return synchy_get_table_id_counter($wpdb->posts, 'ID');
}

/**
 * ID-keyed tables (other than posts) that Sync writes, with how to tell two records apart:
 * [table => ['column' => id column, 'identity' => columns that never change for one record, or []]].
 */
function synchy_get_id_keyed_sync_tables(): array
{
	global $wpdb;

	$tables = [
		$wpdb->terms => ['column' => 'term_id', 'identity' => []],
		$wpdb->term_taxonomy => ['column' => 'term_taxonomy_id', 'identity' => ['taxonomy', 'term_id']],
	];

	foreach (synchy_get_form_plugin_sync_table_specs() as $table => $spec) {
		if (!synchy_is_ajcore_protected_table($table) && (array) ($spec['key_columns'] ?? []) === ['id']) {
			// created_at is set once when a form is made; a different value means a different form.
			$tables[$table] = ['column' => 'id', 'identity' => ['created_at']];
		}
	}

	return (array) apply_filters('synchy_id_keyed_sync_tables', $tables);
}

/** Destination-side E6/E8 for terms, term_taxonomy and form definitions. Read-only. */
function synchy_find_table_id_violations(array $prepared_tables): array
{
	$violations = [];
	$identity_of = static function (array $row, array $columns): ?string {
		if ($columns === []) {
			return null;
		}

		$parts = [];

		foreach ($columns as $column) {
			if (!array_key_exists($column, $row)) {
				return null;
			}
			$parts[] = (string) $row[$column];
		}

		return implode('|', $parts);
	};

	foreach (synchy_get_id_keyed_sync_tables() as $table => $spec) {
		$column = (string) $spec['column'];
		$identity = (array) $spec['identity'];
		$incoming = [];

		foreach ((array) ($prepared_tables[$table]['rows'] ?? []) as $row) {
			if (is_array($row) && (int) ($row[$column] ?? 0) > 0) {
				$incoming[(int) $row[$column]] = $identity_of($row, $identity);
			}
		}

		if ($incoming === []) {
			continue;
		}

		$existing = [];

		foreach (synchy_fetch_rows_by_ids($table, $column, array_keys($incoming), array_merge([$column], $identity)) as $row) {
			$existing[(int) $row[$column]] = $identity_of($row, $identity);
		}

		$violations = array_merge($violations, synchy_evaluate_table_id_rules($table, $incoming, $existing, synchy_get_table_id_counter($table, $column), synchy_get_table_id_floor($table), (int) apply_filters('synchy_post_id_max_counter_jump', 1000000)));
	}

	return $violations;
}

/** Destination-side wrapper for E6/E7: reads this site's rows at the incoming IDs, read-only. */
function synchy_find_post_id_violations(array $prepared_tables): array
{
	global $wpdb;

	$incoming = [];

	foreach ((array) ($prepared_tables[$wpdb->posts]['rows'] ?? []) as $row) {
		if (is_array($row) && (int) ($row['ID'] ?? 0) > 0) {
			$incoming[(int) $row['ID']] = ['post_type' => (string) ($row['post_type'] ?? ''), 'post_date' => (string) ($row['post_date'] ?? ''), 'post_parent' => (int) ($row['post_parent'] ?? 0)];
		}
	}

	if ($incoming === []) {
		return [];
	}

	$existing = [];

	foreach (synchy_fetch_rows_by_ids($wpdb->posts, 'ID', array_keys($incoming), ['ID', 'post_type', 'post_date', 'post_parent']) as $row) {
		$existing[(int) $row['ID']] = ['post_type' => (string) $row['post_type'], 'post_date' => (string) $row['post_date'], 'post_parent' => (int) $row['post_parent']];
	}

	return synchy_evaluate_post_id_rules($incoming, $existing, synchy_get_post_id_counter(), synchy_get_table_id_floor($wpdb->posts), (int) apply_filters('synchy_post_id_max_counter_jump', 1000000));
}

/**
 * Rule F: read-only health numbers. Uses AJ Core's own orphan report when it is loaded, the same
 * queries otherwise. Baselines differ per site and change over time, so a push is judged against
 * the numbers measured just before it (see synchy_customer_file_health_increases()), never "!= N".
 */
function synchy_get_customer_file_health(): array
{
	global $wpdb;

	$objects = $wpdb->prefix . 'aj_storage_objects';
	$files = $wpdb->prefix . 'aj_portal_files';
	$has = static fn(string $table): bool => $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($table))) === $table;
	$health = [];

	if (class_exists('AJCore_Customer_Files') && method_exists('AJCore_Customer_Files', 'orphans')) {
		$orphans = (array) AJCore_Customer_Files::orphans();
		$health['orphanMappings'] = count((array) ($orphans['mappings'] ?? []));
		$health['orphanPortalRows'] = count((array) ($orphans['portal_rows'] ?? []));
	} else {
		if ($has($objects)) {
			$health['orphanMappings'] = (int) $wpdb->get_var("SELECT COUNT(*) FROM `{$objects}` o LEFT JOIN `{$wpdb->posts}` p ON p.`ID` = o.`attachment_id` AND p.`post_type` = 'attachment' WHERE p.`ID` IS NULL");
		}

		if ($has($files)) {
			$health['orphanPortalRows'] = (int) $wpdb->get_var("SELECT COUNT(*) FROM `{$files}` f LEFT JOIN `{$wpdb->posts}` p ON p.`ID` = f.`attachment_id` AND p.`post_type` = 'attachment' WHERE p.`ID` IS NULL");
		}
	}

	if ($has($objects)) {
		$health['mappingMismatch'] = (int) $wpdb->get_var("SELECT COUNT(*) FROM `{$objects}` o JOIN `{$wpdb->posts}` p ON p.`ID` = o.`attachment_id` WHERE o.`content_type` <> '' AND o.`content_type` <> p.`post_mime_type`");
	}

	return $health;
}

/** Pure: which health numbers went up between two readings. Anything in the result is an alert. */
function synchy_customer_file_health_increases(array $before, array $after): array
{
	$increased = [];

	foreach ($after as $metric => $value) {
		if ((int) $value > (int) ($before[$metric] ?? 0)) {
			$increased[(string) $metric] = ['before' => (int) ($before[$metric] ?? 0), 'after' => (int) $value];
		}
	}

	return $increased;
}

function synchy_get_changed_post_ids_for_sync(int $last_sync_time): array
{
	global $wpdb;

	if ($last_sync_time <= 0) {
		$rows = $wpdb->get_col('SELECT `ID` FROM `' . str_replace('`', '``', $wpdb->posts) . '`');
	} else {
		$since = gmdate('Y-m-d H:i:s', $last_sync_time);
		$rows = $wpdb->get_col($wpdb->prepare(
			'SELECT `ID` FROM `' . str_replace('`', '``', $wpdb->posts) . '` WHERE `post_modified_gmt` > %s OR `post_date_gmt` > %s',
			$since,
			$since
		));
	}

	$ids = is_array($rows) ? array_values(array_map('intval', $rows)) : [];

	// Rules A/B: customer files belong to the live site -- never part of what a sync sends.
	$customer = array_flip(synchy_get_customer_file_ids());

	return $customer === [] ? $ids : array_values(array_filter($ids, static fn(int $id): bool => !isset($customer[$id])));
}

/**
 * Read-only inventory of what a "Purge & Sync" could remove on this site -- reporting only, no
 * deletion happens here. Split by post_type (not the single Content-scope bucket everything else
 * uses) because Purge needs independent Posts/Pages/Plugins checkboxes, unlike the rest of Sync
 * which treats all post types as one "Posts & Post Meta" unit.
 */
function synchy_get_protected_plugin_folder_names(): array
{
	$names = ['freesiem-sentinel', 'hostinger', 'hostinger-ai-assistant', 'hostinger-easy-onboarding', 'synchy'];

	if (defined('FREESIEM_SENTINEL_SLUG') && FREESIEM_SENTINEL_SLUG !== '') {
		$names[] = trim((string) FREESIEM_SENTINEL_SLUG, '/');
	}

	if (defined('FREESIEM_SENTINEL_PLUGIN_BASENAME') && FREESIEM_SENTINEL_PLUGIN_BASENAME !== '') {
		$plugin_root = strtok((string) FREESIEM_SENTINEL_PLUGIN_BASENAME, '/');

		if (is_string($plugin_root) && $plugin_root !== '') {
			$names[] = sanitize_file_name($plugin_root);
		}
	}

	return array_values(array_unique($names));
}

function synchy_build_site_purge_inventory(): array
{
	global $wpdb;

	$posts = $wpdb->get_col($wpdb->prepare(
		'SELECT `ID` FROM `' . str_replace('`', '``', $wpdb->posts) . '` WHERE `post_type` = %s AND `post_status` != %s',
		'post',
		'auto-draft'
	));
	$pages = $wpdb->get_col($wpdb->prepare(
		'SELECT `ID` FROM `' . str_replace('`', '``', $wpdb->posts) . '` WHERE `post_type` = %s AND `post_status` != %s',
		'page',
		'auto-draft'
	));

	$plugin_dir = wp_normalize_path(WP_CONTENT_DIR . '/plugins');
	$protected = synchy_get_protected_plugin_folder_names();
	$plugin_folders = [];

	if (is_dir($plugin_dir)) {
		foreach (scandir($plugin_dir) ?: [] as $entry) {
			if ($entry === '.' || $entry === '..' || !is_dir($plugin_dir . '/' . $entry)) {
				continue;
			}

			if (!in_array($entry, $protected, true)) {
				$plugin_folders[] = $entry;
			}
		}
	}

	return [
		'posts' => array_values(array_map('intval', is_array($posts) ? $posts : [])),
		'pages' => array_values(array_map('intval', is_array($pages) ? $pages : [])),
		'pluginFolders' => array_values($plugin_folders),
	];
}

/**
 * Runs a full local Export synchronously, in one request, looping synchy_process_export_job()
 * until it finishes -- Purge's forced-backup step needs a single "click and wait" action, not the
 * chunked/polled flow the Export tab normally drives from the browser.
 */
function synchy_purge_run_backup_export()
{
	$job = synchy_start_export_job(synchy_get_export_options(), true);

	if (is_wp_error($job)) {
		return $job;
	}

	$iterations = 0;

	while (($job['status'] ?? '') === 'running' && $iterations < 1000) {
		$job = synchy_process_export_job($job);
		$iterations++;
	}

	if (($job['status'] ?? '') !== 'complete') {
		return new WP_Error(
			'synchy_purge_backup_failed',
			(string) ($job['message'] ?? __('The backup export did not finish successfully.', 'synchy'))
		);
	}

	return $job;
}

/**
 * Purge deletes content on the *destination*, so that's what must be backed up -- these trigger
 * a real Export run on the destination itself via REST, not a local one. Local Export was the
 * wrong site to back up: it protects the source's own content, not what Purge is about to remove.
 *
 * Deliberately chunked (start, then repeated continue calls), the same pattern the Export tab
 * itself already uses -- a single request that loops until the whole export finishes was tried
 * first and confirmed broken in practice: on a large site it runs past the destination server's
 * own execution time limit and gets killed with a raw HTTP 500, no matter how patient the
 * *source* is willing to be waiting for a response.
 */
function synchy_purge_start_remote_backup(array $options)
{
	return synchy_site_sync_remote_request($options, 'purge/backup/start', 'POST', ['timeout' => 30]);
}

function synchy_purge_continue_remote_backup(array $options, string $job_id)
{
	$result = synchy_site_sync_remote_request(
		$options,
		'purge/backup/continue',
		'POST',
		['timeout' => 90, 'body' => ['job_id' => $job_id]]
	);

	if (!is_wp_error($result) && (string) ($result['job']['status'] ?? '') === 'complete') {
		synchy_set_purge_backup_verified($options);
	}

	return $result;
}

function synchy_get_purge_backup_verified_transient_key(array $options): string
{
	return 'synchy_purge_backup_ok_' . md5((string) ($options['destination_url'] ?? ''));
}

function synchy_set_purge_backup_verified(array $options): void
{
	set_transient(synchy_get_purge_backup_verified_transient_key($options), time(), 30 * MINUTE_IN_SECONDS);
}

function synchy_purge_backup_is_recent(array $options): bool
{
	return (bool) get_transient(synchy_get_purge_backup_verified_transient_key($options));
}

/**
 * Diffs the destination's actual current inventory against this site's -- items on the
 * destination that don't exist here at all, scoped to whichever of posts/pages/pluginFolders the
 * caller selected. Always recomputed fresh (never trusts a client-supplied list), both for the
 * dry-run preview and again, independently, right before the real delete executes.
 */
function synchy_build_purge_diff(array $options, array $selected_scopes): array
{
	$remote = synchy_site_sync_remote_request($options, 'purge/inventory', 'GET', ['timeout' => 30]);

	if (is_wp_error($remote)) {
		return $remote;
	}

	$local = synchy_build_site_purge_inventory();
	$diff = ['posts' => [], 'pages' => [], 'pluginFolders' => []];

	if (in_array('posts', $selected_scopes, true)) {
		$diff['posts'] = array_values(array_diff(
			array_map('intval', (array) ($remote['posts'] ?? [])),
			$local['posts']
		));
	}

	if (in_array('pages', $selected_scopes, true)) {
		$diff['pages'] = array_values(array_diff(
			array_map('intval', (array) ($remote['pages'] ?? [])),
			$local['pages']
		));
	}

	if (in_array('pluginFolders', $selected_scopes, true)) {
		$diff['pluginFolders'] = array_values(array_diff(
			array_map('strval', (array) ($remote['pluginFolders'] ?? [])),
			$local['pluginFolders']
		));
	}

	return $diff;
}

function synchy_get_form_plugin_sync_table_specs(): array
{
	global $wpdb;

	$tables = [
		$wpdb->prefix . 'formy_forms',
		$wpdb->prefix . 'formy_leads',
		$wpdb->prefix . 'formy_lead_notes',
		$wpdb->prefix . 'aj_forms_forms',
		$wpdb->prefix . 'fluentform_entry_details',
		$wpdb->prefix . 'fluentform_form_analytics',
		$wpdb->prefix . 'fluentform_form_meta',
		$wpdb->prefix . 'fluentform_forms',
		$wpdb->prefix . 'fluentform_logs',
		$wpdb->prefix . 'fluentform_submission_meta',
		$wpdb->prefix . 'fluentform_submissions',
	];

	$specs = [];

	foreach ($tables as $table) {
		$specs[$table] = [
			'key_columns' => ['id'],
		];
	}

	return $specs;
}

function synchy_get_wp_formy_sync_tables(): array
{
	global $wpdb;

	$tables = [];

	foreach (array_keys(synchy_get_form_plugin_sync_table_specs()) as $table) {
		if (synchy_is_ajcore_protected_table($table)) {
			continue;
		}

		$table_exists = $wpdb->get_var(
			$wpdb->prepare('SHOW TABLES LIKE %s', $table)
		);

		if ($table_exists === $table) {
			$tables[] = $table;
		}
	}

	return $tables;
}

function synchy_build_sync_snapshot_delta(array $rows, array $previous_fingerprints, array $key_columns, bool $baseline): array
{
	$current = synchy_build_sync_table_fingerprints($rows, $key_columns);
	$changed = [];

	foreach ($rows as $row) {
		$key = synchy_get_sync_row_key($row, $key_columns);

		if ($key === '') {
			continue;
		}

		if ($baseline || !isset($previous_fingerprints[$key]) || $previous_fingerprints[$key] !== ($current[$key] ?? '')) {
			$changed[] = $row;
		}
	}

	return [
		'rows' => $changed,
		'fingerprints' => $current,
		'row_ids' => array_map(static fn(array $row): string => synchy_get_sync_row_key($row, $key_columns), $changed),
	];
}

function synchy_get_sync_option_rows(): array
{
	global $wpdb;

	$rows = $wpdb->get_results(
		'SELECT `option_name`, `option_value`, `autoload` FROM `' . str_replace('`', '``', $wpdb->options) . '`',
		ARRAY_A
	);

	if (!is_array($rows)) {
		return [];
	}

	return array_values(
		array_filter(
			$rows,
			static fn(array $row): bool => synchy_should_sync_option_row($row)
		)
	);
}

function synchy_build_sync_database_delta(array $state, array $selected_scope_ids, bool $force_full = false): array
{
	global $wpdb;

	$specs = synchy_get_sync_table_specs();
	$previous_fingerprints = isset($state['db_fingerprints']) && is_array($state['db_fingerprints']) ? $state['db_fingerprints'] : [];
	$scope_sync_times = isset($state['scope_sync_times']) && is_array($state['scope_sync_times']) ? $state['scope_sync_times'] : [];
	$tables = [];
	$current_fingerprints = [];
	$total_rows = 0;
	$baseline_scopes = [];

	$content_selected = in_array('db_content', $selected_scope_ids, true);
	$taxonomies_selected = in_array('db_taxonomies', $selected_scope_ids, true);

	$content_baseline = false;
	$content_post_ids = [];
	$content_all_post_ids = [];
	$content_deleted_post_ids = [];

	if ($content_selected) {
		$content_last_sync = max(0, (int) ($scope_sync_times['db_content'] ?? 0));
		$content_baseline = $force_full || $content_last_sync <= 0;

		if ($content_baseline) {
			$baseline_scopes[] = 'db_content';
		}

		$content_all_post_ids = synchy_get_changed_post_ids_for_sync(0);
		$content_post_ids = $content_baseline
			? $content_all_post_ids
			: synchy_get_changed_post_ids_for_sync($content_last_sync);

		// A post that's gone from the source entirely never shows up as a "changed" row, so the
		// normal delta above can never catch it -- this compares the full ID list against the
		// full list from the last sync (not gated on $force_full: Full Sync should delete too,
		// same reasoning as the file-deletion fix above). No previous snapshot yet just means
		// nothing to diff against, not "nothing was deleted".
		if (!$content_baseline) {
			$previous_content_post_ids = isset($state['content_post_ids']) && is_array($state['content_post_ids'])
				? array_map('intval', $state['content_post_ids'])
				: [];

			if ($previous_content_post_ids !== []) {
				$content_deleted_post_ids = array_values(array_diff($previous_content_post_ids, $content_all_post_ids));
			}
		}
	}

	$taxonomy_baseline = false;
	$taxonomy_all_rows = [];
	$taxonomy_delta_rows = [];

	if ($taxonomies_selected) {
		$taxonomy_baseline = $force_full || max(0, (int) ($scope_sync_times['db_taxonomies'] ?? 0)) <= 0;

		if ($taxonomy_baseline) {
			$baseline_scopes[] = 'db_taxonomies';
		}

		foreach ([$wpdb->terms, $wpdb->term_taxonomy, $wpdb->term_relationships] as $table) {
			$all_rows = synchy_fetch_all_rows_from_table($table);

			if ($table === $wpdb->term_relationships) {
				$customer_ids = array_flip(synchy_get_customer_file_ids());
				$all_rows = $customer_ids === [] ? $all_rows : array_values(array_filter($all_rows, static fn(array $row): bool => !isset($customer_ids[(int) ($row['object_id'] ?? 0)])));
			}

			$delta = synchy_build_sync_snapshot_delta(
				$all_rows,
				isset($previous_fingerprints[$table]) && is_array($previous_fingerprints[$table]) ? $previous_fingerprints[$table] : [],
				$specs[$table]['key_columns'],
				$taxonomy_baseline
			);

			$current_fingerprints[$table] = $delta['fingerprints'];
			$taxonomy_all_rows[$table] = $all_rows;
			$taxonomy_delta_rows[$table] = $delta['rows'];
		}
	}

	// Nav menu items are small in number, but the postmeta that defines a menu
	// item's type/url/parent and the term_relationships row that defines its
	// menu membership are delta-gated independently (post timestamp vs. row
	// fingerprint). Shipping one without the other lets the destination repair
	// pass either blank out or prune an item that never actually changed. Only
	// when one side shows a genuine nav-menu-relevant change do we force the
	// *complete* current nav-menu snapshot through, so the two can never
	// desync -- an unrelated sync still reports zero pending changes.
	$nav_menu_scope = ['term_ids' => [], 'term_taxonomy_ids' => []];
	$nav_menu_item_ids = [];

	if ($content_selected || $taxonomies_selected) {
		$nav_menu_scope = synchy_get_nav_menu_taxonomy_scope_ids();
	}

	if ($content_selected) {
		$nav_menu_item_ids = synchy_get_nav_menu_item_post_ids();
	}

	$content_touches_nav_menu_item = $content_selected && array_intersect($content_post_ids, $nav_menu_item_ids) !== [];
	$taxonomy_touches_nav_menu = false;

	if ($taxonomies_selected && !$taxonomy_baseline && $nav_menu_scope['term_taxonomy_ids'] !== []) {
		foreach ((array) ($taxonomy_delta_rows[$wpdb->term_relationships] ?? []) as $row) {
			if (is_array($row) && in_array((int) ($row['term_taxonomy_id'] ?? 0), $nav_menu_scope['term_taxonomy_ids'], true)) {
				$taxonomy_touches_nav_menu = true;
				break;
			}
		}
	}

	$should_force_nav_menu_snapshot = $content_selected && $taxonomies_selected
		&& !$content_baseline && !$taxonomy_baseline
		&& ($content_touches_nav_menu_item || $taxonomy_touches_nav_menu);

	if ($content_selected) {
		$post_ids = $should_force_nav_menu_snapshot
			? array_values(array_unique(array_merge($content_post_ids, $nav_menu_item_ids)))
			: $content_post_ids;

		$posts_rows = synchy_fetch_rows_by_ids($wpdb->posts, 'ID', $post_ids);

		if ($posts_rows !== []) {
			$tables[$wpdb->posts] = [
				'scope_id' => 'db_content',
				'key_columns' => $specs[$wpdb->posts]['key_columns'],
				'rows' => $posts_rows,
				'row_ids' => array_values(array_map(static fn(array $row): string => (string) ($row['ID'] ?? ''), $posts_rows)),
				'update_columns' => [],
			];
			$total_rows += count($posts_rows);
		}

		$postmeta_rows = $post_ids === [] ? [] : synchy_fetch_rows_by_ids($wpdb->postmeta, 'post_id', $post_ids);
		$postmeta_protected = array_flip(synchy_get_protected_postmeta_keys());
		$postmeta_rows = array_values(array_filter($postmeta_rows, static fn(array $row): bool => !isset($postmeta_protected[(string) ($row['meta_key'] ?? '')])));

		if ($postmeta_rows !== []) {
			$tables[$wpdb->postmeta] = [
				'scope_id' => 'db_content',
				'key_columns' => $specs[$wpdb->postmeta]['key_columns'],
				'rows' => $postmeta_rows,
				'row_ids' => array_values(array_map(static fn(array $row): string => (string) ($row['meta_id'] ?? ''), $postmeta_rows)),
				'update_columns' => [],
			];
			$total_rows += count($postmeta_rows);
		}
	}

	if (in_array('db_options', $selected_scope_ids, true)) {
		$options_baseline = $force_full || max(0, (int) ($scope_sync_times['db_options'] ?? 0)) <= 0;

		if ($options_baseline) {
			$baseline_scopes[] = 'db_options';
		}

		$options_delta = synchy_build_sync_snapshot_delta(
			synchy_get_sync_option_rows(),
			isset($previous_fingerprints[$wpdb->options]) && is_array($previous_fingerprints[$wpdb->options]) ? $previous_fingerprints[$wpdb->options] : [],
			$specs[$wpdb->options]['key_columns'],
			$options_baseline
		);
		$current_fingerprints[$wpdb->options] = $options_delta['fingerprints'];

		if ($options_delta['rows'] !== []) {
			$tables[$wpdb->options] = [
				'scope_id' => 'db_options',
				'key_columns' => $specs[$wpdb->options]['key_columns'],
				'rows' => $options_delta['rows'],
				'row_ids' => $options_delta['row_ids'],
				'update_columns' => $specs[$wpdb->options]['update_columns'],
			];
			$total_rows += count($options_delta['rows']);

			// See synchy_get_nav_menu_location_term_ids_from_option_rows() / synchy_force_nav_menu_snapshot_for_term_ids():
			// an Options-only sync (Taxonomies unselected, or selected but this particular menu's
			// terms didn't otherwise change) can still carry a changed nav_menu_locations mapping
			// via theme_mods_*. Without forcing the referenced menu's snapshot through here too,
			// the destination has no terms/term_taxonomy data to repair that mapping against, and
			// a location silently starts pointing at whatever the source term_id means locally.
			$nav_menu_location_term_ids = synchy_get_nav_menu_location_term_ids_from_option_rows($options_delta['rows']);

			if ($nav_menu_location_term_ids !== []) {
				$total_rows += synchy_force_nav_menu_snapshot_for_term_ids($tables, $specs, $nav_menu_location_term_ids);
			}
		}
	}

	if ($taxonomies_selected) {
		foreach ([$wpdb->terms, $wpdb->term_taxonomy, $wpdb->term_relationships] as $table) {
			$rows = $taxonomy_delta_rows[$table] ?? [];

			if ($should_force_nav_menu_snapshot) {
				$rows = synchy_merge_forced_nav_menu_sync_rows($table, $taxonomy_all_rows[$table] ?? [], $rows, $specs[$table]['key_columns'], $nav_menu_scope);
			}

			if ($rows === []) {
				continue;
			}

			$tables[$table] = [
				'scope_id' => 'db_taxonomies',
				'key_columns' => $specs[$table]['key_columns'],
				'rows' => $rows,
				'row_ids' => array_map(static fn(array $row): string => synchy_get_sync_row_key($row, $specs[$table]['key_columns']), $rows),
				'update_columns' => $specs[$table]['update_columns'] ?? [],
			];
			$total_rows += count($rows);
		}
	}

	if (in_array('db_wp_formy', $selected_scope_ids, true)) {
		$wp_formy_baseline = $force_full || max(0, (int) ($scope_sync_times['db_wp_formy'] ?? 0)) <= 0;

		if ($wp_formy_baseline) {
			$baseline_scopes[] = 'db_wp_formy';
		}

		foreach (synchy_get_wp_formy_sync_tables() as $table) {
			if (!isset($specs[$table])) {
				continue;
			}

			$delta = synchy_build_sync_snapshot_delta(
				synchy_fetch_all_rows_from_table($table),
				isset($previous_fingerprints[$table]) && is_array($previous_fingerprints[$table]) ? $previous_fingerprints[$table] : [],
				$specs[$table]['key_columns'],
				$wp_formy_baseline
			);

			$current_fingerprints[$table] = $delta['fingerprints'];

			if ($delta['rows'] === []) {
				continue;
			}

			$tables[$table] = [
				'scope_id' => 'db_wp_formy',
				'key_columns' => $specs[$table]['key_columns'],
				'rows' => $delta['rows'],
				'row_ids' => $delta['row_ids'],
				'update_columns' => $specs[$table]['update_columns'] ?? [],
			];
			$total_rows += count($delta['rows']);
		}
	}

	$table_counts = [];

	foreach ($tables as $table => $data) {
		$table_counts[$table] = count((array) ($data['rows'] ?? []));
	}

	return [
		'mode' => $baseline_scopes !== [] ? 'baseline' : 'delta',
		'tables' => $tables,
		'table_counts' => $table_counts,
		'total_rows' => $total_rows,
		'current_fingerprints' => $current_fingerprints,
		'baseline_scopes' => array_values(array_unique($baseline_scopes)),
		'selected_scopes' => array_values($selected_scope_ids),
		'content_all_post_ids' => $content_all_post_ids,
		'deleted_post_ids' => $content_deleted_post_ids,
	];
}

/**
 * Human-readable rendering of one column's value for the "view pending DB rows" preview --
 * unserializes arrays/objects (option_value, meta_value, etc. are frequently serialized PHP)
 * and pretty-prints them, and caps length so one huge value (post_content, a big option) can't
 * blow up the preview response or the modal it's rendered into.
 */
function synchy_format_sync_row_value_preview($value): string
{
	$decoded = is_string($value) ? maybe_unserialize($value) : $value;

	if (is_array($decoded) || is_object($decoded)) {
		$encoded = wp_json_encode($decoded, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
		$formatted = is_string($encoded) ? $encoded : print_r($decoded, true);
	} else {
		$formatted = (string) $decoded;
	}

	if (strlen($formatted) > 2000) {
		$formatted = substr($formatted, 0, 2000) . "\n... (truncated)";
	}

	return $formatted;
}

/**
 * Turns the 'tables' portion of a db_delta (synchy_build_sync_database_delta()) into a plain,
 * JSON-friendly structure the "view pending DB rows" modal can render directly -- one entry per
 * table, one entry per row, one entry per column. Only ever called on demand (a dedicated AJAX
 * action), never as part of the regular preview, since formatting every pending row can be slow
 * on a large delta.
 */
function synchy_build_sync_pending_rows_preview(array $tables): array
{
	$preview = [];

	foreach ($tables as $table => $data) {
		$key_columns = (array) ($data['key_columns'] ?? []);
		$rows = (array) ($data['rows'] ?? []);
		$table_rows = [];

		foreach ($rows as $row) {
			if (!is_array($row)) {
				continue;
			}

			$fields = [];

			foreach ($row as $column => $value) {
				$fields[] = [
					'column' => (string) $column,
					'value' => synchy_format_sync_row_value_preview($value),
				];
			}

			$table_rows[] = [
				'key' => synchy_get_sync_row_key($row, $key_columns),
				'fields' => $fields,
			];
		}

		if ($table_rows !== []) {
			$preview[] = [
				'table' => (string) $table,
				'rows' => $table_rows,
			];
		}
	}

	return $preview;
}

function synchy_sync_sql_value($value): string
{
	if ($value === null) {
		return 'NULL';
	}

	if (is_bool($value)) {
		return $value ? '1' : '0';
	}

	if (is_int($value) || is_float($value)) {
		return (string) $value;
	}

	return "'" . esc_sql((string) $value) . "'";
}

function synchy_build_sync_upsert_statements(string $table, array $rows, array $key_columns, array $update_columns = []): array
{
	if ($rows === []) {
		return [];
	}

	$columns = array_keys(reset($rows));
	$update_columns = $update_columns === [] ? array_values(array_diff($columns, $key_columns)) : $update_columns;
	$statements = [];

	foreach (array_chunk($rows, 100) as $chunk) {
		$values_sql = [];

		foreach ($chunk as $row) {
			$ordered_values = [];

			foreach ($columns as $column) {
				$ordered_values[] = synchy_sync_sql_value($row[$column] ?? null);
			}

			$values_sql[] = '(' . implode(', ', $ordered_values) . ')';
		}

		$update_sql = [];

		foreach ($update_columns as $column) {
			$escaped = '`' . str_replace('`', '``', $column) . '`';
			$update_sql[] = $escaped . ' = VALUES(' . $escaped . ')';
		}

		$statements[] = 'INSERT INTO `' . str_replace('`', '``', $table) . '` ('
			. implode(', ', array_map(static fn(string $column): string => '`' . str_replace('`', '``', $column) . '`', $columns))
			. ') VALUES ' . implode(",\n", $values_sql)
			. ($update_sql !== [] ? ' ON DUPLICATE KEY UPDATE ' . implode(', ', $update_sql) : '')
			. ';';
	}

	return $statements;
}

/**
 * Postmeta is applied by (post_id, meta_key), never by meta_id: meta_id is an arbitrary
 * auto-increment that differs per site, so keying on it overwrote (or lost to) unrelated rows
 * on a destination that had created its own meta. For every incoming (post, key) pair the
 * destination's rows for that pair are removed and the incoming rows inserted with a fresh
 * meta_id. Keys the destination has but the source doesn't send are left alone.
 */
function synchy_build_sync_postmeta_statements(string $table, array $rows): array
{
	$protected_keys = array_flip(synchy_get_protected_postmeta_keys());
	$rows = array_values(array_filter($rows, static fn($row): bool => is_array($row) && (int) ($row['post_id'] ?? 0) > 0 && (string) ($row['meta_key'] ?? '') !== '' && !isset($protected_keys[(string) $row['meta_key']])));

	if ($rows === []) {
		return [];
	}

	$pairs = [];
	$insert_rows = [];

	foreach ($rows as $row) {
		$pairs[(int) $row['post_id'] . "\n" . (string) $row['meta_key']] = [(int) $row['post_id'], (string) $row['meta_key']];
		$insert_rows[] = [
			'post_id' => $row['post_id'],
			'meta_key' => $row['meta_key'],
			'meta_value' => $row['meta_value'] ?? null,
		];
	}

	$quoted_table = '`' . str_replace('`', '``', $table) . '`';
	$statements = [];

	foreach (array_chunk(array_values($pairs), 100) as $chunk) {
		$conditions = [];

		foreach ($chunk as [$post_id, $meta_key]) {
			$conditions[] = '(`post_id` = ' . $post_id . ' AND `meta_key` = ' . synchy_sync_sql_value($meta_key) . ')';
		}

		$statements[] = 'DELETE FROM ' . $quoted_table . ' WHERE ' . implode(' OR ', $conditions) . ';';
	}

	return array_merge($statements, synchy_build_sync_upsert_statements($table, $insert_rows, ['post_id', 'meta_key'], []));
}

function synchy_build_sync_table_statements(string $table, array $data): array
{
	global $wpdb;

	if ($table === $wpdb->postmeta) {
		return synchy_build_sync_postmeta_statements($table, (array) ($data['rows'] ?? []));
	}

	return synchy_build_sync_upsert_statements(
		$table,
		(array) ($data['rows'] ?? []),
		(array) ($data['key_columns'] ?? []),
		(array) ($data['update_columns'] ?? [])
	);
}

function synchy_write_sync_sql_file(array $tables, string $path)
{
	$sql = "-- Backup & Restore Sync Delta\n";
	$sql .= '-- Generated at ' . gmdate('c') . "\n\n";

	foreach ($tables as $table => $data) {
		if (synchy_is_ajcore_protected_table((string) $table)) {
			continue;
		}

		$sql .= '-- Table: ' . $table . "\n";

		foreach (
			synchy_build_sync_table_statements((string) $table, (array) $data) as $statement
		) {
			$sql .= $statement . "\n\n";
		}
	}

	if (file_put_contents($path, $sql) === false) {
		return new WP_Error('synchy_sync_sql_write_failed', __('Synchy could not write the sync SQL file.', 'synchy'));
	}

	return true;
}

function synchy_get_sync_file_scope_top_level_entries(array $file_delta): array
{
	$entries = [];
	$current_file_paths = (array) ($file_delta['current_file_paths'] ?? []);

	foreach ($current_file_paths as $scope_id => $paths) {
		$scope_id = (string) $scope_id;

		foreach ((array) $paths as $path) {
			$segments = array_values(array_filter(explode('/', ltrim(wp_normalize_path((string) $path), '/')), 'strlen'));

			if ($scope_id === 'files_themes' && ($segments[0] ?? '') === 'themes' && count($segments) > 2 && !empty($segments[1])) {
				$entries['themes'][] = (string) $segments[1];
			}
		}
	}

	foreach ($entries as $key => $values) {
		$values = array_values(array_unique(array_map('strval', (array) $values)));
		natcasesort($values);
		$entries[$key] = array_values($values);
	}

	return $entries;
}

function synchy_build_sync_manifest(array $file_delta, array $db_delta, int $sync_time, array $options): array
{
	global $wpdb;

	$tables = [];
	$deleted_paths = [];
	$site_version = isset($file_delta['site_version']) && is_array($file_delta['site_version'])
		? synchy_normalize_site_sync_version($file_delta['site_version'])
		: (isset($db_delta['site_version']) && is_array($db_delta['site_version'])
			? synchy_normalize_site_sync_version($db_delta['site_version'])
			: []);

	foreach ($db_delta['tables'] as $table => $data) {
		if (synchy_is_ajcore_protected_table((string) $table)) {
			continue;
		}

		$tables[$table] = [
			'keyColumns' => array_values((array) ($data['key_columns'] ?? [])),
			'updateColumns' => array_values((array) ($data['update_columns'] ?? [])),
			'rowIds' => array_values((array) ($data['row_ids'] ?? [])),
			'rowCount' => (int) count((array) ($data['rows'] ?? [])),
			'rows' => array_values((array) ($data['rows'] ?? [])),
		];
	}

	// Users are never synced and their IDs differ per site: tell the destination who each author is.
	$authors = [];

	foreach ((array) ($tables[$wpdb->posts]['rows'] ?? []) as $post_row) {
		$author_id = (int) ($post_row['post_author'] ?? 0);

		if ($author_id > 0 && !isset($authors[$author_id])) {
			$user = get_userdata($author_id);
			$authors[$author_id] = $user ? ['login' => (string) $user->user_login, 'email' => (string) $user->user_email] : [];
		}
	}

	return [
		'plugin' => 'Backup & Restore',
		'authors' => $authors,
		'pluginVersion' => synchy_get_display_version(),
		'mode' => (string) ($db_delta['mode'] ?? $file_delta['mode'] ?? 'delta'),
		'syncedAt' => $sync_time,
		'syncId' => (string) ($file_delta['sync_id'] ?? $db_delta['sync_id'] ?? ''),
		'siteVersion' => $site_version,
		'source' => [
			'homeUrl' => home_url('/'),
			'siteUrl' => site_url('/'),
			'homeUrlAliases' => synchy_get_sync_source_url_aliases('home'),
			'siteUrlAliases' => synchy_get_sync_source_url_aliases('siteurl'),
			'absPath' => wp_normalize_path(ABSPATH),
			'contentPath' => wp_normalize_path(WP_CONTENT_DIR),
			'dbPrefix' => $wpdb->prefix,
		],
		'destination' => [
			'url' => (string) ($options['destination_url'] ?? ''),
		],
		'scopes' => [
			'selected' => array_values(array_unique(array_merge(
				(array) ($file_delta['selected_scopes'] ?? []),
				(array) ($db_delta['selected_scopes'] ?? [])
			))),
			'selectedLabels' => synchy_get_sync_scope_labels(array_values(array_unique(array_merge(
				(array) ($file_delta['selected_scopes'] ?? []),
				(array) ($db_delta['selected_scopes'] ?? [])
			)))),
			'baseline' => array_values(array_unique(array_merge(
				(array) ($file_delta['baseline_scopes'] ?? []),
				(array) ($db_delta['baseline_scopes'] ?? [])
			))),
		],
		'files' => [
			'count' => (int) ($file_delta['count'] ?? 0),
			'bytes' => (int) ($file_delta['bytes'] ?? 0),
			'paths' => array_values(array_map(static fn(array $file): string => (string) $file['archive_path'], (array) ($file_delta['files'] ?? []))),
			'excludedPaths' => array_values((array) ($file_delta['excluded_paths'] ?? [])),
			'excludedCount' => (int) ($file_delta['excluded_count'] ?? 0),
			'managedTopLevelEntries' => synchy_get_sync_file_scope_top_level_entries($file_delta),
			'deletedPaths' => (static function () use ($file_delta, &$deleted_paths): array {
				foreach ((array) ($file_delta['deleted_paths'] ?? []) as $paths) {
					foreach ((array) $paths as $path) {
						$path = (string) $path;

						// Protected paths are never uploaded, so they must never be deleted either.
						if ($path !== '' && !synchy_is_sync_file_excluded($path)) {
							$deleted_paths[] = $path;
						}
					}
				}

				$deleted_paths = array_values(array_unique($deleted_paths));
				sort($deleted_paths);

				return $deleted_paths;
			})(),
		],
		'database' => [
			'totalRows' => (int) ($db_delta['total_rows'] ?? 0),
			'tableCounts' => (array) ($db_delta['table_counts'] ?? []),
			'tables' => $tables,
			'deletedPostIds' => array_values(array_unique(array_map('intval', (array) ($db_delta['deleted_post_ids'] ?? [])))),
		],
	];
}

function synchy_get_sync_source_url_aliases(string $type): array
{
	$type = $type === 'siteurl' ? 'siteurl' : 'home';
	$current = $type === 'siteurl' ? site_url('/') : home_url('/');
	$stored = (string) get_option($type);
	$aliases = [$current, $stored];

	$normalized = [];

	foreach ($aliases as $alias) {
		$alias = trim((string) $alias);

		if ($alias === '') {
			continue;
		}

		$normalized[] = $alias;
		$normalized[] = untrailingslashit($alias);
	}

	$normalized = array_values(array_unique(array_filter($normalized, static fn($value): bool => is_string($value) && $value !== '')));

	return $normalized;
}

function synchy_get_sync_preview_selection(array $source): array
{
	$selection_present = !empty($source['synchy_sync_preview_selection_present']);
	$scope_definitions = synchy_get_sync_scope_definitions();
	$file_scope_ids = [];

	foreach ((array) ($source['synchy_sync_selected_file_scopes'] ?? []) as $scope_id) {
		$scope_id = sanitize_key((string) $scope_id);

		if (
			$scope_id !== ''
			&& isset($scope_definitions[$scope_id])
			&& (string) ($scope_definitions[$scope_id]['group'] ?? '') === 'files'
		) {
			$file_scope_ids[] = $scope_id;
		}
	}

	$db_tables = [];

	foreach ((array) ($source['synchy_sync_selected_db_tables'] ?? []) as $table) {
		$table = wp_normalize_path(sanitize_text_field((string) $table));

		if ($table !== '') {
			$db_tables[] = $table;
		}
	}

	return [
		'selection_present' => $selection_present,
		'file_scope_ids' => array_values(array_unique($file_scope_ids)),
		'db_tables' => array_values(array_unique($db_tables)),
	];
}

function synchy_should_force_full_sync(array $source): bool
{
	$mode = sanitize_key((string) ($source['synchy_sync_run_mode'] ?? ''));

	return $mode === 'full';
}

function synchy_filter_sync_file_delta_by_selection(array $file_delta, array $selection): array
{
	if (empty($selection['selection_present'])) {
		return $file_delta;
	}

	$allowed_scope_ids = array_values(array_unique(array_map('strval', (array) ($selection['file_scope_ids'] ?? []))));
	$files = [];
	$total_bytes = 0;

	foreach ((array) ($file_delta['files'] ?? []) as $file) {
		$scope_id = (string) ($file['scope_id'] ?? '');

		if (!in_array($scope_id, $allowed_scope_ids, true)) {
			continue;
		}

		$files[] = $file;
		$total_bytes += (int) ($file['size'] ?? 0);
	}

	return array_replace(
		$file_delta,
		[
			'files' => $files,
			'count' => count($files),
			'bytes' => $total_bytes,
			'selected_scopes' => $allowed_scope_ids,
			'baseline_scopes' => array_values(array_intersect((array) ($file_delta['baseline_scopes'] ?? []), $allowed_scope_ids)),
		]
	);
}

function synchy_filter_sync_database_delta_by_selection(array $db_delta, array $selection): array
{
	if (empty($selection['selection_present'])) {
		return $db_delta;
	}

	$selected_tables = array_values(array_unique(array_map('strval', (array) ($selection['db_tables'] ?? []))));
	$selected_lookup = array_fill_keys($selected_tables, true);
	$tables = [];
	$table_counts = [];
	$current_fingerprints = [];
	$total_rows = 0;
	$selected_scopes = [];
	$baseline_scopes = [];

	foreach ((array) ($db_delta['tables'] ?? []) as $table => $data) {
		if (!isset($selected_lookup[$table])) {
			continue;
		}

		$tables[$table] = $data;
		$table_counts[$table] = count((array) ($data['rows'] ?? []));
		$total_rows += $table_counts[$table];

		if (isset($db_delta['current_fingerprints'][$table])) {
			$current_fingerprints[$table] = $db_delta['current_fingerprints'][$table];
		}

		$scope_id = (string) ($data['scope_id'] ?? '');

		if ($scope_id !== '') {
			$selected_scopes[$scope_id] = true;

			if (in_array($scope_id, (array) ($db_delta['baseline_scopes'] ?? []), true)) {
				$baseline_scopes[$scope_id] = true;
			}
		}
	}

	return array_replace(
		$db_delta,
		[
			'tables' => $tables,
			'table_counts' => $table_counts,
			'total_rows' => $total_rows,
			'current_fingerprints' => $current_fingerprints,
			'selected_scopes' => array_keys($selected_scopes),
			'baseline_scopes' => array_keys($baseline_scopes),
		]
	);
}

function synchy_build_sync_preview_tree(array $file_delta, array $db_delta): array
{
	$scope_definitions = synchy_get_sync_scope_definitions();
	$file_groups = [];

	foreach ((array) ($file_delta['files'] ?? []) as $file) {
		$scope_id = (string) ($file['scope_id'] ?? '');

		if ($scope_id === '') {
			continue;
		}

		if (!isset($file_groups[$scope_id])) {
			$file_groups[$scope_id] = [
				'id' => $scope_id,
				'label' => (string) ($scope_definitions[$scope_id]['label'] ?? $scope_id),
				'count' => 0,
				'bytes' => 0,
				'files' => [],
				'paths' => [],
			];
		}

		$file_groups[$scope_id]['count']++;
		$file_groups[$scope_id]['bytes'] += (int) ($file['size'] ?? 0);
		$file_groups[$scope_id]['files'][] = [
			'path' => (string) ($file['archive_path'] ?? ''),
			'size' => (int) ($file['size'] ?? 0),
		];
		$file_groups[$scope_id]['paths'][] = (string) ($file['archive_path'] ?? '');
	}

	foreach ($file_groups as &$group) {
		sort($group['paths']);
		usort(
			$group['files'],
			static fn(array $left, array $right): int => strcmp((string) ($left['path'] ?? ''), (string) ($right['path'] ?? ''))
		);
	}
	unset($group);

	$db_tables = [];

	foreach ((array) ($db_delta['tables'] ?? []) as $table => $data) {
		$scope_id = (string) ($data['scope_id'] ?? '');
		$db_tables[] = [
			'id' => $table,
			'table' => $table,
			'label' => $table,
			'scopeId' => $scope_id,
			'scopeLabel' => (string) ($scope_definitions[$scope_id]['label'] ?? ''),
			'rowCount' => count((array) ($data['rows'] ?? [])),
			'rowIds' => array_slice(array_values((array) ($data['row_ids'] ?? [])), 0, 25),
		];
	}

	return [
		'fileGroups' => array_values($file_groups),
		'databaseTables' => $db_tables,
	];
}

function synchy_prepare_sync_payload(array $options, array $selection = [], bool $force_full = false): array|WP_Error
{
	$state = synchy_get_sync_state();
	$selected_scope_ids = synchy_get_selected_sync_scope_ids($options);

	if ($selected_scope_ids === []) {
		return new WP_Error('synchy_sync_no_scope_selected', __('Select at least one file or database scope before previewing or syncing.', 'synchy'));
	}

	$state['last_sync_time'] = synchy_get_sync_last_time();
	$file_delta = synchy_collect_sync_file_delta($state, synchy_get_selected_sync_scope_ids($options, 'files'), $force_full);
	$db_delta = synchy_build_sync_database_delta($state, synchy_get_selected_sync_scope_ids($options, 'database'), $force_full);

	if (!$force_full && !empty($selection['selection_present'])) {
		$file_delta = synchy_filter_sync_file_delta_by_selection($file_delta, $selection);
		$db_delta = synchy_filter_sync_database_delta_by_selection($db_delta, $selection);
	}

	$sync_time = time();
	$manifest = synchy_build_sync_manifest($file_delta, $db_delta, $sync_time, $options);
	$sync_id = (string) ($manifest['syncId'] ?? ($file_delta['sync_id'] ?? $db_delta['sync_id'] ?? ''));
	$site_version = synchy_build_next_site_sync_version($options, $sync_id, (string) ($manifest['mode'] ?? 'delta'));
	$file_delta['site_version'] = $site_version;
	$db_delta['site_version'] = $site_version;
	$manifest['siteVersion'] = $site_version;
	$baseline_scope_ids = array_values(array_unique(array_merge(
		(array) ($file_delta['baseline_scopes'] ?? []),
		(array) ($db_delta['baseline_scopes'] ?? [])
	)));
	$effective_selected_scope_ids = array_values(array_unique(array_merge(
		(array) ($file_delta['selected_scopes'] ?? []),
		(array) ($db_delta['selected_scopes'] ?? [])
	)));
	$scope_sync_times = isset($state['scope_sync_times']) && is_array($state['scope_sync_times']) ? $state['scope_sync_times'] : [];

	foreach (synchy_build_sync_scope_time_watermarks($effective_selected_scope_ids, $sync_time) as $scope_id => $scope_time) {
		$scope_sync_times[$scope_id] = max($sync_time, (int) $scope_time);
	}

	$next_state = [
		'last_sync_time' => $sync_time,
		'db_fingerprints' => array_replace(
			isset($state['db_fingerprints']) && is_array($state['db_fingerprints']) ? $state['db_fingerprints'] : [],
			(array) ($db_delta['current_fingerprints'] ?? [])
		),
		'scope_sync_times' => $scope_sync_times,
		'file_paths' => array_replace(
			isset($state['file_paths']) && is_array($state['file_paths']) ? $state['file_paths'] : [],
			(array) ($file_delta['current_file_paths'] ?? [])
		),
		'content_post_ids' => isset($db_delta['content_all_post_ids'])
			? array_values(array_unique(array_map('intval', (array) $db_delta['content_all_post_ids'])))
			: (isset($state['content_post_ids']) && is_array($state['content_post_ids']) ? $state['content_post_ids'] : []),
		'site_version' => $site_version,
	];

	$summary = [
		'mode' => $baseline_scope_ids !== [] ? 'baseline' : 'delta',
		'siteVersion' => $site_version,
		'sourcePath' => wp_normalize_path(WP_CONTENT_DIR),
		'destinationPath' => (string) ($options['destination_url'] ?? ''),
		'filesCount' => (int) ($manifest['files']['count'] ?? 0),
		'filesBytes' => (int) ($manifest['files']['bytes'] ?? 0),
		'filePaths' => array_slice((array) ($manifest['files']['paths'] ?? []), 0, 40),
		'excludedFilePaths' => array_slice((array) ($manifest['files']['excludedPaths'] ?? []), 0, 40),
		'excludedFilesCount' => (int) ($manifest['files']['excludedCount'] ?? 0),
		'deletedPaths' => array_slice((array) ($manifest['files']['deletedPaths'] ?? []), 0, 40),
		'deletedCount' => count((array) ($manifest['files']['deletedPaths'] ?? [])),
		'dbRows' => (int) ($manifest['database']['totalRows'] ?? 0),
		'dbSyncDisabled' => (int) ($manifest['database']['totalRows'] ?? 0) === 0 && !synchy_has_selected_database_sync_scope($options),
		'protectedOptionsCount' => count(synchy_get_ajcore_protected_option_names()),
		'protectedTablesCount' => count(synchy_get_ajcore_protected_table_suffixes()),
		// Dry-run info: customer files on this site (rule A) are never sent; say how many are skipped.
		'customerFilesSkipped' => count(synchy_get_customer_file_ids()),
		'customerFilesSkippedIds' => array_slice(synchy_get_customer_file_ids(), 0, 20),
		'liveOwnedUploadDirs' => synchy_describe_live_owned_upload_dirs(),
		'tableCounts' => (array) ($manifest['database']['tableCounts'] ?? []),
		'lastSyncTime' => synchy_get_sync_last_time(),
		'syncedAt' => $sync_time,
		'selectedScopes' => $effective_selected_scope_ids,
		'selectedScopeLabels' => synchy_get_sync_scope_labels($effective_selected_scope_ids),
		'pendingBaselineScopes' => $baseline_scope_ids,
		'pendingBaselineLabels' => synchy_get_sync_scope_labels($baseline_scope_ids),
		'previewTree' => synchy_build_sync_preview_tree($file_delta, $db_delta),
		'forceFull' => $force_full,
	];

	return [
		'file_delta' => $file_delta,
		'db_delta' => $db_delta,
		'manifest' => $manifest,
		'next_state' => $next_state,
		'summary' => $summary,
	];
}

function synchy_write_sync_package_from_parts(array $file_delta, array $db_delta, int $sync_time, array $options, string $temp_dir)
{
	// Rule E2 tripwire: customer files are filtered out when posts are selected, so none can reach
	// here. If one does, that filter has a bug -- stop and say so rather than send it.
	$leaked = synchy_find_customer_files_in_payload((array) ($db_delta['tables'] ?? []));

	if ($leaked !== []) {
		return new WP_Error(
			'synchy_customer_file_in_payload',
			sprintf(
				/* translators: %s: comma-separated post IDs */
				__('Sync stopped before sending: the package contained customer file records (IDs %s). The live site owns them, so none may be sent. This is a bug in the sync selection, not something to override.', 'synchy'),
				implode(', ', array_slice($leaked, 0, 10))
			)
		);
	}

	$manifest = synchy_build_sync_manifest($file_delta, $db_delta, $sync_time, $options);
	$manifest_path = wp_normalize_path(trailingslashit($temp_dir) . 'manifest.json');
	$sql_path = wp_normalize_path(trailingslashit($temp_dir) . 'delta.sql');
	$zip_path = wp_normalize_path(trailingslashit($temp_dir) . 'sync-package.zip');
	$manifest_json = wp_json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);

	if ($manifest_json === false || file_put_contents($manifest_path, $manifest_json) === false) {
		return new WP_Error('synchy_sync_manifest_write_failed', __('Synchy could not write the sync manifest file.', 'synchy'));
	}

	$sql_written = synchy_write_sync_sql_file((array) ($db_delta['tables'] ?? []), $sql_path);

	if (is_wp_error($sql_written)) {
		return $sql_written;
	}

	$zip = new ZipArchive();
	$result = $zip->open($zip_path, ZipArchive::CREATE | ZipArchive::OVERWRITE);

	if ($result !== true) {
		return new WP_Error('synchy_sync_zip_open_failed', __('Synchy could not open the sync package for writing.', 'synchy'));
	}

	foreach ((array) ($file_delta['files'] ?? []) as $file) {
		if (!$zip->addFile((string) $file['absolute_path'], (string) $file['archive_path'])) {
			$zip->close();
			return new WP_Error(
				'synchy_sync_zip_add_file_failed',
				sprintf(
					/* translators: %s: file path inside the archive */
					__('Synchy could not add %s to the sync package.', 'synchy'),
					(string) $file['archive_path']
				)
			);
		}
	}

	$zip->addFile($sql_path, '.synchy-sync/db/delta.sql');
	$zip->addFile($manifest_path, '.synchy-sync/db/manifest.json');
	$zip->close();

	return [
		'manifest' => $manifest,
		'zip_path' => $zip_path,
		'manifest_path' => $manifest_path,
		'sql_path' => $sql_path,
	];
}

function synchy_get_full_sync_file_batch_group(string $scope_id, string $archive_path): array
{
	$segments = array_values(array_filter(explode('/', ltrim(wp_normalize_path($archive_path), '/')), 'strlen'));
	$root = $segments[0] ?? '';

	if ($scope_id === 'files_plugins') {
		$slug = $segments[1] ?? basename($archive_path);
		return [
			'key' => 'plugin:' . $slug,
			'label' => 'Plugin / ' . $slug,
			'path' => $root . '/' . $slug,
		];
	}

	if ($scope_id === 'files_mu_plugins') {
		$name = $segments[1] ?? basename($archive_path);
		return [
			'key' => 'mu-plugin:' . $name,
			'label' => 'MU Plugin / ' . $name,
			'path' => $root . '/' . $name,
		];
	}

	if ($scope_id === 'files_themes') {
		$slug = $segments[1] ?? basename($archive_path);
		return [
			'key' => 'theme:' . $slug,
			'label' => 'Theme / ' . $slug,
			'path' => $root . '/' . $slug,
		];
	}

	if ($scope_id === 'files_uploads') {
		$year = $segments[1] ?? '';
		$month = $segments[2] ?? '';

		if (preg_match('/^\d{4}$/', $year) && preg_match('/^\d{2}$/', $month)) {
			return [
				'key' => 'uploads:' . $year . '/' . $month,
				'label' => 'Uploads / ' . $year . ' / ' . $month,
				'path' => $root . '/' . $year . '/' . $month,
			];
		}

		if ($year !== '') {
			return [
				'key' => 'uploads:' . $year,
				'label' => 'Uploads / ' . $year,
				'path' => $root . '/' . $year,
			];
		}

		return [
			'key' => 'uploads:root',
			'label' => 'Uploads / Root',
			'path' => $root,
		];
	}

	return [
		'key' => $scope_id . ':' . ($segments[1] ?? ($segments[0] ?? 'root')),
		'label' => $archive_path,
		'path' => $archive_path,
	];
}

function synchy_finalize_full_sync_file_batch(array $base_batch, array $files, int $part_number = 0): array
{
	$total_bytes = 0;

	foreach ($files as $file) {
		$total_bytes += (int) ($file['size'] ?? 0);
	}

	$part_suffix = $part_number > 0 ? '-part-' . str_pad((string) $part_number, 2, '0', STR_PAD_LEFT) : '';
	$label = (string) ($base_batch['label'] ?? '') . ($part_number > 0 ? ' / Part ' . $part_number : '');

	return [
		'batch_id' => sanitize_key((string) ($base_batch['batch_id'] ?? '') . $part_suffix),
		'type' => 'files',
		'scope_id' => (string) ($base_batch['scope_id'] ?? ''),
		'label' => $label,
		'object_path' => (string) ($base_batch['object_path'] ?? ''),
		'file_count' => count($files),
		'db_rows' => 0,
		'work_units' => $total_bytes,
		'files' => array_values($files),
		'tables' => [],
	];
}

function synchy_split_full_sync_file_batch(array $base_batch, array $files): array
{
	usort(
		$files,
		static fn(array $left, array $right): int => strcmp((string) ($left['archive_path'] ?? ''), (string) ($right['archive_path'] ?? ''))
	);

	$max_bytes = synchy_get_full_sync_batch_max_bytes();
	$max_files = synchy_get_full_sync_batch_max_files();
	$chunks = [];
	$current = [];
	$current_bytes = 0;
	$part = 1;

	foreach ($files as $file) {
		$size = (int) ($file['size'] ?? 0);
		$would_exceed = $current !== [] && (($current_bytes + $size) > $max_bytes || count($current) >= $max_files);

		if ($would_exceed) {
			$chunks[] = synchy_finalize_full_sync_file_batch($base_batch, $current, count($chunks) > 0 || count($files) > count($current) ? $part : 0);
			$current = [];
			$current_bytes = 0;
			$part++;
		}

		$current[] = $file;
		$current_bytes += $size;
	}

	if ($current !== []) {
		$chunks[] = synchy_finalize_full_sync_file_batch($base_batch, $current, count($chunks) > 0 ? $part : 0);
	}

	return $chunks;
}

function synchy_split_full_sync_database_batch(array $base_batch, array $tables): array
{
	$max_rows = synchy_get_full_sync_batch_max_rows();
	$batches = [];
	$current_tables = [];
	$current_rows = 0;
	$part = 1;

	foreach ($tables as $table_name => $table_data) {
		$rows = array_values((array) ($table_data['rows'] ?? []));
		$row_ids = array_values((array) ($table_data['row_ids'] ?? []));
		$key_columns = array_values((array) ($table_data['key_columns'] ?? []));
		$update_columns = array_values((array) ($table_data['update_columns'] ?? []));

		foreach (array_chunk($rows, $max_rows) as $row_index => $row_chunk) {
			$id_chunk = array_slice($row_ids, $row_index * $max_rows, count($row_chunk));

			if ($current_rows > 0 && ($current_rows + count($row_chunk)) > $max_rows) {
				$batches[] = [
					'batch_id' => sanitize_key((string) ($base_batch['batch_id'] ?? '') . '-part-' . str_pad((string) $part, 2, '0', STR_PAD_LEFT)),
					'type' => 'database',
					'scope_id' => (string) ($base_batch['scope_id'] ?? ''),
					'label' => (string) ($base_batch['label'] ?? '') . ' / Part ' . $part,
					'object_path' => (string) ($base_batch['object_path'] ?? ''),
					'file_count' => 0,
					'db_rows' => $current_rows,
					'work_units' => $current_rows,
					'files' => [],
					'tables' => $current_tables,
				];
				$current_tables = [];
				$current_rows = 0;
				$part++;
			}

			$current_tables[$table_name] = [
				'scope_id' => (string) ($table_data['scope_id'] ?? ''),
				'key_columns' => $key_columns,
				'update_columns' => $update_columns,
				'rows' => $row_chunk,
				'row_ids' => $id_chunk,
			];
			$current_rows += count($row_chunk);
		}
	}

	if ($current_rows > 0) {
		$batches[] = [
			'batch_id' => sanitize_key((string) ($base_batch['batch_id'] ?? '') . (count($batches) > 0 ? '-part-' . str_pad((string) $part, 2, '0', STR_PAD_LEFT) : '')),
			'type' => 'database',
			'scope_id' => (string) ($base_batch['scope_id'] ?? ''),
			'label' => (string) ($base_batch['label'] ?? '') . (count($batches) > 0 ? ' / Part ' . $part : ''),
			'object_path' => (string) ($base_batch['object_path'] ?? ''),
			'file_count' => 0,
			'db_rows' => $current_rows,
			'work_units' => $current_rows,
			'files' => [],
			'tables' => $current_tables,
		];
	}

	// A scope's rows (e.g. every term/term_taxonomy/term_relationships row for
	// db_taxonomies) can be split across several of these parts. The
	// destination's nav-menu repair pass must know when it has seen the last
	// part for a scope before it can safely treat its accumulated state as
	// complete -- otherwise it risks deleting real menu items whose
	// relationship row simply hasn't arrived yet. Stamp that position here,
	// once the true part count for this scope is known.
	$scope_part_total = count($batches);

	foreach ($batches as $index => $batch) {
		$batches[$index]['scope_part_index'] = $index + 1;
		$batches[$index]['scope_part_total'] = $scope_part_total;
	}

	return $batches;
}

function synchy_extract_active_plugins_option_batch(array &$db_delta): array
{
	global $wpdb;

	$options_table = (string) $wpdb->options;
	$options_data = isset($db_delta['tables'][$options_table]) && is_array($db_delta['tables'][$options_table])
		? $db_delta['tables'][$options_table]
		: [];

	if ($options_data === []) {
		return [];
	}

	$rows = (array) ($options_data['rows'] ?? []);
	$row_ids = (array) ($options_data['row_ids'] ?? []);
	$activation_rows = [];
	$remaining_rows = [];
	$remaining_row_ids = [];

	foreach ($rows as $index => $row) {
		if (is_array($row) && (string) ($row['option_name'] ?? '') === 'active_plugins') {
			$activation_rows[] = $row;
			continue;
		}

		$remaining_rows[] = $row;

		if (array_key_exists($index, $row_ids)) {
			$remaining_row_ids[] = $row_ids[$index];
		}
	}

	if ($activation_rows === []) {
		return [];
	}

	if ($remaining_rows === []) {
		unset($db_delta['tables'][$options_table], $db_delta['table_counts'][$options_table]);
	} else {
		$db_delta['tables'][$options_table]['rows'] = $remaining_rows;
		$db_delta['tables'][$options_table]['row_ids'] = $remaining_row_ids;
		$db_delta['table_counts'][$options_table] = count($remaining_rows);
	}

	$db_delta['total_rows'] = max(0, (int) ($db_delta['total_rows'] ?? 0) - count($activation_rows));

	return [
		$options_table => [
			'scope_id' => 'db_plugin_activation',
			'key_columns' => (array) ($options_data['key_columns'] ?? ['option_name']),
			'rows' => $activation_rows,
			'row_ids' => ['active_plugins'],
			'update_columns' => (array) ($options_data['update_columns'] ?? ['option_value', 'autoload']),
		],
	];
}

function synchy_build_full_sync_batches(array $file_delta, array $db_delta): array
{
	$batches = [];
	$file_groups = [];

	foreach ((array) ($file_delta['files'] ?? []) as $file) {
		$scope_id = (string) ($file['scope_id'] ?? '');

		if ($scope_id === '') {
			continue;
		}

		$group = synchy_get_full_sync_file_batch_group($scope_id, (string) ($file['archive_path'] ?? ''));
		$key = $scope_id . '|' . (string) ($group['key'] ?? '');

		if (!isset($file_groups[$key])) {
			$file_groups[$key] = [
				'batch_id' => sanitize_key('batch-file-' . $scope_id . '-' . md5((string) ($group['path'] ?? $group['key'] ?? ''))),
				'scope_id' => $scope_id,
				'label' => (string) ($group['label'] ?? $scope_id),
				'object_path' => (string) ($group['path'] ?? ''),
				'files' => [],
			];
		}

		$file_groups[$key]['files'][] = $file;
	}

	foreach ($file_groups as $group) {
		$chunks = synchy_split_full_sync_file_batch(
			[
				'batch_id' => (string) $group['batch_id'],
				'scope_id' => (string) $group['scope_id'],
				'label' => (string) $group['label'],
				'object_path' => (string) $group['object_path'],
			],
			(array) ($group['files'] ?? [])
		);
		$batches = array_merge($batches, $chunks);
	}

	$scope_labels = [
		'db_content' => 'Database / Posts & Post Meta',
		'db_options' => 'Database / Options',
		'db_taxonomies' => 'Database / Terms & Taxonomies',
		'db_wp_formy' => 'Database / Forms',
		'db_plugin_activation' => 'Database / Plugin Activation',
	];
	$plugin_activation_tables = synchy_extract_active_plugins_option_batch($db_delta);
	$db_scope_tables = [];

	foreach ((array) ($db_delta['tables'] ?? []) as $table_name => $table_data) {
		$scope_id = (string) ($table_data['scope_id'] ?? '');

		if ($scope_id === '') {
			continue;
		}

		if (!isset($db_scope_tables[$scope_id])) {
			$db_scope_tables[$scope_id] = [];
		}

		$db_scope_tables[$scope_id][$table_name] = $table_data;
	}

	foreach ($db_scope_tables as $scope_id => $tables) {
		$batches = array_merge(
			$batches,
			synchy_split_full_sync_database_batch(
				[
					'batch_id' => sanitize_key('batch-db-' . $scope_id),
					'scope_id' => (string) $scope_id,
					'label' => $scope_labels[$scope_id] ?? ('Database / ' . $scope_id),
					'object_path' => (string) $scope_id,
				],
				$tables
			)
		);
	}

	if ($plugin_activation_tables !== []) {
		$batches = array_merge(
			$batches,
			synchy_split_full_sync_database_batch(
				[
					'batch_id' => 'batch-db-db_plugin_activation',
					'scope_id' => 'db_plugin_activation',
					'label' => $scope_labels['db_plugin_activation'],
					'object_path' => 'db_plugin_activation',
				],
				$plugin_activation_tables
			)
		);
	}

	foreach ($batches as $index => &$batch) {
		$batch['sequence'] = $index + 1;
		$batch['status'] = 'pending';
	}
	unset($batch);

	return $batches;
}

function synchy_build_full_sync_preview_batches(array $batches): array
{
	return array_values(
		array_map(
			static function (array $batch): array {
				return [
					'batchId' => (string) ($batch['batch_id'] ?? ''),
					'type' => (string) ($batch['type'] ?? ''),
					'scopeId' => (string) ($batch['scope_id'] ?? ''),
					'label' => (string) ($batch['label'] ?? ''),
					'sequence' => (int) ($batch['sequence'] ?? 0),
					'status' => (string) ($batch['status'] ?? 'pending'),
					'fileCount' => (int) ($batch['file_count'] ?? 0),
					'dbRows' => (int) ($batch['db_rows'] ?? 0),
					'workUnits' => (int) ($batch['work_units'] ?? 0),
				];
			},
			$batches
		)
	);
}

function synchy_build_sync_package(array $options, bool $preview_only = false, array $selection = [], bool $force_full = false)
{
	$payload = synchy_prepare_sync_payload($options, $selection, $force_full);

	if (is_wp_error($payload)) {
		return $payload;
	}

	$file_delta = (array) ($payload['file_delta'] ?? []);
	$db_delta = (array) ($payload['db_delta'] ?? []);
	$manifest = (array) ($payload['manifest'] ?? []);
	$next_state = (array) ($payload['next_state'] ?? []);
	$summary = (array) ($payload['summary'] ?? []);

	if ($force_full) {
		$batches = synchy_build_full_sync_batches($file_delta, $db_delta);
		$summary['syncId'] = 'full-' . gmdate('YmdHis') . '-' . strtolower(wp_generate_password(6, false, false));
		$summary['batches'] = synchy_build_full_sync_preview_batches($batches);
		$summary['totalBatches'] = count($batches);
		$summary['totalWorkUnits'] = array_sum(array_map(static fn(array $batch): int => (int) ($batch['work_units'] ?? 0), $batches));
	}

	if ($preview_only) {
		return [
			'preview' => $summary,
			'manifest' => $manifest,
			'next_state' => $next_state,
		];
	}

	if ($summary['filesCount'] === 0 && $summary['dbRows'] === 0 && $summary['mode'] === 'delta') {
		return [
			'no_changes' => true,
			'preview' => $summary,
			'manifest' => $manifest,
			'next_state' => $next_state,
		];
	}

	$temp_dir = synchy_prepare_sync_temp_dir($summary['mode']);

	if (is_wp_error($temp_dir)) {
		return $temp_dir;
	}

	$package_written = synchy_write_sync_package_from_parts($file_delta, $db_delta, (int) ($summary['syncedAt'] ?? time()), $options, $temp_dir);

	if (is_wp_error($package_written)) {
		synchy_rrmdir($temp_dir);

		return $package_written;
	}

	return [
		'preview' => $summary,
		'manifest' => (array) ($package_written['manifest'] ?? $manifest),
		'next_state' => $next_state,
		'temp_dir' => $temp_dir,
		'zip_path' => (string) ($package_written['zip_path'] ?? ''),
	];
}

function synchy_get_export_included_items(): array
{
	return [
		[
			'label' => __('WordPress database', 'synchy'),
			'description' => __('Full SQL export of the current WordPress database, without API keys when that filter is on.', 'synchy'),
		],
		[
			'label' => __('WordPress core files', 'synchy'),
			'description' => __('Root files plus wp-admin and wp-includes for a portable full-site package.', 'synchy'),
		],
		[
			'label' => __('Plugins', 'synchy'),
			'description' => __('Everything in wp-content/plugins needed by the live site.', 'synchy'),
		],
		[
			'label' => __('Themes', 'synchy'),
			'description' => __('All themes in wp-content/themes so the package is migration-ready.', 'synchy'),
		],
		[
			'label' => __('MU plugins', 'synchy'),
			'description' => __('Any must-use plugins in wp-content/mu-plugins.', 'synchy'),
		],
		[
			'label' => __('Uploads and media', 'synchy'),
			'description' => __('The full uploads library from wp-content/uploads.', 'synchy'),
		],
		[
			'label' => __('Package metadata', 'synchy'),
			'description' => __('Manifest details like site URL, timestamps, versions, checksums.', 'synchy'),
		],
	];
}

function synchy_get_export_filter_groups(): array
{
	return [
		// Also strips credentials from the database dump; see synchy_redact_export_row().
		'exclude_api_keys' => [
			'label' => __('API keys and credentials', 'synchy'),
			'description' => __('Blanks API keys, tokens, secrets and saved passwords in the database. Re-enter them after a restore.', 'synchy'),
			'patterns' => ['wp-config.php', 'wp-config.php.*', 'synchy-config-backups/', '.env', '.env.*', 'wp-content/plugins/ajcore/config/synced-settings.json'],
		],
		'exclude_vcs' => [
			'label' => __('Version control artifacts', 'synchy'),
			'description' => __('Skip repository metadata and automation files that do not belong in a restore package.', 'synchy'),
			'patterns' => ['.git/', '.github/', '.gitignore', '.gitattributes', '.gitlab/', '.svn/', '.hg/'],
		],
		'exclude_local_dev' => [
			'label' => __('Local development files', 'synchy'),
			'description' => __('Skip machine-specific folders and environment files used for local tooling and editors.', 'synchy'),
			'patterns' => ['.ddev/', '.idea/', '.vscode/', '*.code-workspace', '.env', '.env.*'],
		],
		'exclude_os_junk' => [
			'label' => __('Operating system junk', 'synchy'),
			'description' => __('Exclude Mac and Windows metadata that should never be migrated.', 'synchy'),
			'patterns' => ['.DS_Store', '__MACOSX/', 'Thumbs.db', 'desktop.ini'],
		],
		'exclude_cache_temp' => [
			'label' => __('Cache and temporary files', 'synchy'),
			'description' => __('Exclude runtime caches, upgrade leftovers, and transient logs.', 'synchy'),
			'patterns' => ['wp-content/cache/', 'wp-content/upgrade/', 'wp-content/uploads/cache/', 'error_log', 'debug.log'],
		],
		'exclude_existing_backups' => [
			'label' => __('Existing backup archives', 'synchy'),
			'description' => __('Prevent recursive backup-of-backup packages and stale restore artifacts.', 'synchy'),
			'patterns' => ['wp-content/ai1wm-backups/', 'wp-content/updraft/', 'wp-content/backups/', 'wp-content/duplicator/', 'wp-content/uploads/synchy-backups/', 'wp-content/uploads/synchy-sync/', 'wp-content/uploads/ajcore-backups/', 'wp-snapshots/'],
		],
		'exclude_dev_artifacts' => [
			'label' => __('Development build artifacts', 'synchy'),
			'description' => __('Exclude folders that are usually safe to omit from a production restore package.', 'synchy'),
			'patterns' => ['node_modules/', 'coverage/', '.sass-cache/'],
		],
		'exclude_ajcore_runtime' => [
			'label' => __('AJ Core runtime and environment data', 'synchy'),
			'description' => __('AJ Core rebuilds portal runtime data from live Stripe and the shared DB. Keep live shared DB settings, Stripe settings, site UUID, mappings, leads, tasks, service requests, event log, and sync history on the destination while still including the public product snapshot and WordPress media library.', 'synchy'),
			'patterns' => [
				'wp-config.php',
				'wp-content/plugins/ajcore/config/synced-settings.json',
				'wp-content/plugins/ajcore/releases/',
				'wp-content/plugins/ajcore/bin/',
				'wp-content/plugins/ajcore/.git/',
				'wp-content/plugins/ajcore/.DS_Store',
				'*.sql',
				'*.sqlite',
				'*.db',
				'*.log',
				'.git/',
				'.DS_Store',
			],
		],
	];
}

function synchy_render_readme_list(array $items): void
{
	if ($items === []) {
		return;
	}
	?>
	<ul class="synchy-readme-list">
		<?php foreach ($items as $item) : ?>
			<li class="synchy-text-break"><?php echo esc_html((string) $item); ?></li>
		<?php endforeach; ?>
	</ul>
	<?php
}

function synchy_render_export_readme_panel(array $options): void
{
	$filter_groups = synchy_get_export_filter_groups();
	$active_filters = [];
	$inactive_filters = [];
	$custom_excludes = array_values(
		array_filter(
			array_map('trim', preg_split('/\r\n|\r|\n/', (string) ($options['custom_excludes'] ?? '')) ?: []),
			static fn(string $line): bool => $line !== ''
		)
	);

	foreach ($filter_groups as $key => $group) {
		$row = [
			'label' => (string) ($group['label'] ?? $key),
			'description' => (string) ($group['description'] ?? ''),
			'patterns' => array_map('strval', (array) ($group['patterns'] ?? [])),
		];

		if (!empty($options[$key])) {
			$active_filters[] = $row;
		} else {
			$inactive_filters[] = $row;
		}
	}
	?>
	<details class="synchy-readme-panel">
		<summary><?php esc_html_e('Read Included / Excluded Files', 'synchy'); ?></summary>
		<div class="synchy-readme-panel__body">
			<div class="synchy-readme-grid">
				<div>
					<h3><?php esc_html_e('Export Includes', 'synchy'); ?></h3>
					<?php synchy_render_readme_list(array_map(static fn(array $item): string => (string) $item['label'] . ' - ' . (string) $item['description'], synchy_get_export_included_items())); ?>
				</div>
				<div>
					<h3><?php esc_html_e('Always Excluded at Runtime', 'synchy'); ?></h3>
					<?php
					synchy_render_readme_list([
						__('The selected export destination folder, when it is inside this WordPress install.', 'synchy'),
						'wp-content/uploads/synchy-temp/',
						'wp-config-ddev.php',
						__('Unreadable files, symlinks, and directories PHP cannot traverse.', 'synchy'),
					]);
					?>
				</div>
			</div>

			<h3><?php esc_html_e('Enabled Default Exclude Filters', 'synchy'); ?></h3>
			<div class="synchy-readme-sections">
				<?php foreach ($active_filters as $filter) : ?>
					<div class="synchy-readme-section">
						<strong><?php echo esc_html($filter['label']); ?></strong>
						<span><?php echo esc_html($filter['description']); ?></span>
						<?php synchy_render_readme_list($filter['patterns']); ?>
					</div>
				<?php endforeach; ?>
			</div>

			<?php if ($custom_excludes !== []) : ?>
				<h3><?php esc_html_e('Custom Excludes', 'synchy'); ?></h3>
				<?php synchy_render_readme_list($custom_excludes); ?>
			<?php endif; ?>

			<?php if ($inactive_filters !== []) : ?>
				<h3><?php esc_html_e('Available but Currently Disabled Filters', 'synchy'); ?></h3>
				<div class="synchy-readme-sections">
					<?php foreach ($inactive_filters as $filter) : ?>
						<div class="synchy-readme-section">
							<strong><?php echo esc_html($filter['label']); ?></strong>
							<span><?php echo esc_html($filter['description']); ?></span>
							<?php synchy_render_readme_list($filter['patterns']); ?>
						</div>
					<?php endforeach; ?>
				</div>
			<?php endif; ?>
		</div>
	</details>
	<?php
}

function synchy_get_sync_file_exclusion_readme_items(): array
{
	return [
		__('Blank or invalid archive paths.', 'synchy'),
		'plugins/freesiem-sentinel/',
		'plugins/synchy/',
		'plugins/hostinger/',
		'plugins/hostinger-ai-assistant/',
		'plugins/hostinger-easy-onboarding/',
		__('The current Sentinel plugin folder, detected from the active plugin basename.', 'synchy'),
		__('Hostinger must-use plugin files whose filename contains hostinger.', 'synchy'),
		__('AJ Core runtime files outside the allowed AJ Core code folders.', 'synchy'),
		'plugins/ajcore/config/synced-settings.json',
		'plugins/ajcore/.git/',
		'plugins/ajcore/bin/',
		'plugins/ajcore/releases/',
		'.DS_Store',
		'Thumbs.db',
		'desktop.ini',
		'uploads/ast-block-templates-json/index.html',
		'uploads/synchy-backups/',
		'uploads/synchy-import/',
		'uploads/synchy-site-sync/',
		'uploads/synchy-sync/',
		'.git/',
		'.github/',
		'.svn/',
		'.hg/',
		'node_modules/',
		'coverage/',
		'__MACOSX/',
	];
}

function synchy_get_sync_database_exclusion_readme_items(): array
{
	return [
		__('Database scopes only include selected rows from the selected database areas.', 'synchy'),
		__('Options home and siteurl are excluded so Sync does not rewrite the destination URL.', 'synchy'),
		__('WordPress transients, cron, update/version markers, uninstall state, and migration flags are excluded.', 'synchy'),
		__('Backup & Restore/Synchy job state, export history, import state, sync state, and saved destination credentials are excluded.', 'synchy'),
		__('freeSIEM Sentinel options and runtime state are excluded.', 'synchy'),
		__('AJ Core protected options and portal/customer portal cache prefixes are excluded.', 'synchy'),
		__('Hostinger, Action Scheduler, analytics, onboarding, survey, Spectra/UAGB, SureForms, WPForms, WP Formy runtime/version, LifterLMS/course runtime, and similar plugin runtime option prefixes are excluded.', 'synchy'),
		__('Options ending in _db_version or _current_version are excluded.', 'synchy'),
		__('AJ Core form definitions are included in the Forms database scope; AJ Core leads and lead notes are intentionally excluded as submitted user data.', 'synchy'),
		__('Client portal and Stripe runtime tables are intentionally excluded from the Forms database scope; the public product snapshot is included by the Options scope.', 'synchy'),
	];
}

function synchy_render_sync_readme_panel(array $options): void
{
	$scope_definitions = synchy_get_sync_scope_definitions();
	$selected_scope_ids = synchy_get_selected_sync_scope_ids($options);
	$file_scopes = [];
	$database_scopes = [];

	foreach ($scope_definitions as $scope_id => $scope) {
		$line = sprintf(
			'%1$s%2$s - %3$s',
			in_array((string) $scope_id, $selected_scope_ids, true) ? __('Selected: ', 'synchy') : __('Available: ', 'synchy'),
			(string) ($scope['label'] ?? $scope_id),
			(string) ($scope['description'] ?? '')
		);

		if (($scope['group'] ?? '') === 'database') {
			$database_scopes[] = $line;
		} else {
			$file_scopes[] = $line;
		}
	}
	?>
	<details class="synchy-readme-panel">
		<summary><?php esc_html_e('Read Sync Includes / Excludes', 'synchy'); ?></summary>
		<div class="synchy-readme-panel__body">
			<div class="synchy-readme-grid">
				<div>
					<h3><?php esc_html_e('File Scopes', 'synchy'); ?></h3>
					<?php synchy_render_readme_list($file_scopes); ?>
				</div>
				<div>
					<h3><?php esc_html_e('Database Scopes', 'synchy'); ?></h3>
					<?php synchy_render_readme_list($database_scopes); ?>
				</div>
			</div>

			<h3><?php esc_html_e('File Paths Always Excluded from Sync Packages', 'synchy'); ?></h3>
			<?php synchy_render_readme_list(synchy_get_sync_file_exclusion_readme_items()); ?>

			<h3><?php esc_html_e('Database Rows and Options Excluded from Sync', 'synchy'); ?></h3>
			<?php synchy_render_readme_list(synchy_get_sync_database_exclusion_readme_items()); ?>
		</div>
	</details>
	<?php
}

function synchy_get_notice_key(): string
{
	$user_id = get_current_user_id();

	return SYNCHY_NOTICE_PREFIX . ($user_id > 0 ? (string) $user_id : 'guest');
}

function synchy_set_notice(string $type, string $message): void
{
	set_transient(
		synchy_get_notice_key(),
		[
			'type' => $type,
			'message' => $message,
		],
		120
	);
}

function synchy_get_notice(): ?array
{
	$notice = get_transient(synchy_get_notice_key());

	if (!is_array($notice) || empty($notice['message'])) {
		return null;
	}

	delete_transient(synchy_get_notice_key());

	return $notice;
}

function synchy_render_notice(): void
{
	$notice = synchy_get_notice();

		if ($notice === null) {
			$page = isset($_GET['page']) ? sanitize_key(wp_unslash((string) $_GET['page'])) : '';
			$settings_updated = isset($_GET['settings-updated']) ? sanitize_text_field(wp_unslash((string) $_GET['settings-updated'])) : '';

			if ($page === 'synchy-site-sync' && $settings_updated === 'true') {
				$notice = [
					'type' => 'success',
					'message' => __('Destination connection settings saved.', 'synchy'),
				];
			} else {
				return;
			}
		}

	$class = $notice['type'] === 'error' ? 'notice notice-error' : 'notice notice-success';
	?>
	<div class="<?php echo esc_attr($class); ?>">
		<p><?php echo esc_html((string) $notice['message']); ?></p>
	</div>
	<?php
}

add_action('admin_notices', function (): void {
	$page = isset($_GET['page']) ? sanitize_key(wp_unslash((string) $_GET['page'])) : '';

	if ($page !== '' && str_starts_with($page, 'synchy')) {
		return;
	}

	synchy_render_notice();
});

add_action('admin_bar_menu', function (WP_Admin_Bar $admin_bar): void {
	if (!current_user_can('manage_options')) {
		return;
	}

	$admin_bar->add_node([
		'id' => 'synchy-site-sync-version',
		'title' => esc_html(synchy_get_site_sync_version_display_label()),
		'href' => admin_url('admin.php?page=synchy-site-sync'),
		'meta' => [
			'title' => synchy_get_site_sync_version_display_title(),
		],
	]);
}, 90);

add_action('wp_footer', function (): void {
	if (is_admin() || !current_user_can('manage_options')) {
		return;
	}

	$label = synchy_get_site_sync_version_display_label();
	$title = synchy_get_site_sync_version_display_title();
	?>
	<style>
		.synchy-site-version-badge {
			position: fixed;
			right: 16px;
			bottom: 16px;
			z-index: 99999;
			display: inline-flex;
			align-items: center;
			gap: 8px;
			padding: 8px 11px;
			border: 1px solid rgba(18, 50, 59, 0.18);
			border-radius: 999px;
			background: rgba(255, 255, 255, 0.96);
			box-shadow: 0 10px 24px rgba(18, 35, 28, 0.16);
			color: #12323b;
			font: 700 12px/1.2 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
			text-decoration: none;
		}
		.synchy-site-version-badge:hover,
		.synchy-site-version-badge:focus {
			color: #12323b;
			text-decoration: none;
			border-color: rgba(31, 143, 95, 0.45);
			box-shadow: 0 12px 28px rgba(18, 35, 28, 0.2);
		}
		.synchy-site-version-badge__dot {
			width: 8px;
			height: 8px;
			border-radius: 50%;
			background: #19cb78;
		}
		@media (max-width: 782px) {
			.synchy-site-version-badge {
				right: 10px;
				bottom: 10px;
				max-width: calc(100vw - 20px);
			}
		}
	</style>
	<a class="synchy-site-version-badge" href="<?php echo esc_url(admin_url('admin.php?page=synchy-site-sync')); ?>" title="<?php echo esc_attr($title); ?>">
		<span class="synchy-site-version-badge__dot" aria-hidden="true"></span>
		<span><?php echo esc_html($label); ?></span>
	</a>
	<?php
});

function synchy_get_last_export(): array
{
	$value = get_option(SYNCHY_LAST_EXPORT_OPTION, []);

	return is_array($value) ? $value : [];
}

function synchy_export_history_contains_package(array $history, string $package_id): bool
{
	foreach ($history as $entry) {
		if (($entry['package_id'] ?? '') === $package_id) {
			return true;
		}
	}

	return false;
}

function synchy_is_export_artifact_readable($artifact): bool
{
	return is_array($artifact) && !empty($artifact['path']) && is_readable((string) $artifact['path']);
}

function synchy_is_export_record_available(array $record): bool
{
	$archive = $record['artifacts']['archive'] ?? null;

	return synchy_is_export_artifact_readable($archive);
}

function synchy_get_ddev_scaffolding_assets(): array
{
	$directory = wp_normalize_path(plugin_dir_path(__FILE__) . 'assets/ddev-scaffolding');
	$files = [
		'create-ddev-site-from-synchy-export.sh',
		'create-ddev-site-from-synchy-export.ps1',
		'create-ddev-site-from-synchy-export.bat',
	];
	$assets = [];

	foreach ($files as $file) {
		$path = wp_normalize_path(trailingslashit($directory) . $file);

		if (is_readable($path)) {
			$assets[$file] = $path;
		}
	}

	return $assets;
}

function synchy_get_export_bundle_filename(array $entry): string
{
	$package_name = sanitize_file_name((string) ($entry['package_name'] ?? $entry['package_id'] ?? 'synchy-export'));

	return ($package_name !== '' ? $package_name : 'synchy-export') . '-ddev-download.zip';
}

function synchy_get_export_bundle_path(array $entry): string
{
	$artifacts = isset($entry['artifacts']) && is_array($entry['artifacts']) ? $entry['artifacts'] : [];
	$anchor_dir = '';

	// Prefer the directory of a file that actually exists (the archive first).
	foreach (['archive', 'manifest', 'installer'] as $artifact_type) {
		$path = wp_normalize_path((string) (($artifacts[$artifact_type] ?? [])['path'] ?? ''));

		if ($path !== '' && is_file($path)) {
			$dir = wp_normalize_path(dirname($path));

			if (is_dir($dir) && is_writable($dir)) {
				$anchor_dir = $dir;
				break;
			}
		}
	}

	// Nothing on disk — fall back to the recorded save directory.
	if ($anchor_dir === '') {
		$candidate = synchy_resolve_output_directory_path((string) ($entry['output_directory'] ?? ''));

		if ($candidate !== '' && is_dir($candidate) && is_writable($candidate)) {
			$anchor_dir = $candidate;
		}
	}

	if ($anchor_dir === '') {
		return '';
	}

	return wp_normalize_path(trailingslashit($anchor_dir) . synchy_get_export_bundle_filename($entry));
}

function synchy_get_export_bundle_readme(array $entry): string
{
	$package_name = (string) ($entry['package_name'] ?? $entry['package_id'] ?? 'Synchy export');

	return <<<README
Synchy DDEV Local Site Bundle
============================

Package: {$package_name}

This bundle contains:
- the Synchy export archive zip
- the Synchy installer PHP file
- the Synchy manifest JSON file
- DDEV helper scripts for macOS, Linux, and Windows

The scripts can run from any folder as long as all files from this bundle stay together in that folder.
They create the restored DDEV site under the current user's home directory:
- macOS/Linux: \$HOME/Projects/sites
- Windows PowerShell: \$HOME\\Projects\\sites

Prerequisites
-------------
- Docker Desktop or Docker Engine
- DDEV
- macOS/Linux: python3, unzip, rsync
- Windows: PowerShell and robocopy

macOS
-----
1. Extract this bundle.
2. Open Terminal in the extracted folder.
3. Run:
   chmod +x ./create-ddev-site-from-synchy-export.sh
   ./create-ddev-site-from-synchy-export.sh

Linux
-----
1. Extract this bundle.
2. Open a terminal in the extracted folder.
3. Run:
   chmod +x ./create-ddev-site-from-synchy-export.sh
   ./create-ddev-site-from-synchy-export.sh

Windows
-------
1. Extract this bundle.
2. Double-click create-ddev-site-from-synchy-export.bat, or open PowerShell in the extracted folder and run:
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\create-ddev-site-from-synchy-export.ps1

README;
}

function synchy_build_export_download_bundle(array $entry)
{
	$artifacts = isset($entry['artifacts']) && is_array($entry['artifacts']) ? $entry['artifacts'] : [];
	$bundle_path = synchy_get_export_bundle_path($entry);

	if ($bundle_path === '') {
		return new WP_Error('synchy_bundle_path_missing', __('Synchy could not determine where to write the download bundle.', 'synchy'));
	}

	if (!class_exists('ZipArchive')) {
		return new WP_Error('synchy_bundle_zip_missing', __('The PHP ZipArchive extension is required to build the download bundle. Use the individual ZIP / installer.php / manifest links instead.', 'synchy'));
	}

	// The package archive is the only file the bundle genuinely needs. The
	// installer and manifest are included when present; a missing one no longer
	// blocks the whole download (use the individual links for those).
	if (!synchy_is_export_artifact_readable($artifacts['archive'] ?? null)) {
		$missing = [];

		foreach (['archive' => 'package .zip', 'installer' => 'installer.php', 'manifest' => 'manifest.json'] as $type => $label) {
			if (!synchy_is_export_artifact_readable($artifacts[$type] ?? null)) {
				$missing[] = $label;
			}
		}

		return new WP_Error(
			'synchy_bundle_artifact_missing',
			sprintf(
				/* translators: %s: comma-separated list of missing file labels */
				__('These export files are no longer on disk: %s. Nothing to bundle.', 'synchy'),
				implode(', ', $missing)
			)
		);
	}

	// Zipping a multi-hundred-MB archive can run well past the default
	// max_execution_time on shared hosting.
	@set_time_limit(0);

	if (function_exists('wp_raise_memory_limit')) {
		wp_raise_memory_limit('admin');
	}

	if (file_exists($bundle_path)) {
		@unlink($bundle_path);
	}

	$zip = new ZipArchive();

	if ($zip->open($bundle_path, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
		return new WP_Error('synchy_bundle_write_failed', sprintf(
			/* translators: %s: directory path */
			__('Synchy could not create the download bundle in %s (directory not writable).', 'synchy'),
			dirname($bundle_path)
		));
	}

	foreach (['archive', 'installer', 'manifest'] as $artifact_type) {
		if (!synchy_is_export_artifact_readable($artifacts[$artifact_type] ?? null)) {
			continue;
		}

		$path = wp_normalize_path((string) $artifacts[$artifact_type]['path']);
		$filename = sanitize_file_name((string) ($artifacts[$artifact_type]['filename'] ?? basename($path)));
		$entry_name = $filename !== '' ? $filename : basename($path);

		if (!$zip->addFile($path, $entry_name)) {
			$zip->close();
			@unlink($bundle_path);
			return new WP_Error('synchy_bundle_add_failed', __('Synchy could not add an export file to the download bundle.', 'synchy'));
		}

		synchy_maybe_optimize_zip_entry($zip, $entry_name);
	}

	foreach (synchy_get_ddev_scaffolding_assets() as $filename => $path) {
		$zip->addFile($path, $filename);
	}

	$zip->addFromString('README-DDEV.txt', synchy_get_export_bundle_readme($entry));
	$zip->close();

	return [
		'label' => __('Download Export Bundle', 'synchy'),
		'filename' => basename($bundle_path),
		'path' => $bundle_path,
	];
}

function synchy_ensure_export_download_bundle(array $entry)
{
	$bundle = $entry['artifacts']['bundle'] ?? null;

	if (synchy_is_export_artifact_readable($bundle)) {
		return $bundle;
	}

	return synchy_build_export_download_bundle($entry);
}

function synchy_build_export_history_entry_from_manifest_path(string $manifest_path): array
{
	$manifest_path = wp_normalize_path($manifest_path);

	if (!is_readable($manifest_path)) {
		return [];
	}

	$contents = file_get_contents($manifest_path);

	if ($contents === false) {
		return [];
	}

	$manifest = json_decode($contents, true);

	if (!is_array($manifest) || empty($manifest['package_id'])) {
		return [];
	}

	$directory = wp_normalize_path(dirname($manifest_path));
	$archive_filename = sanitize_file_name((string) ($manifest['artifacts']['archive']['filename'] ?? ''));
	$installer_filename = sanitize_file_name((string) ($manifest['artifacts']['installer']['filename'] ?? ''));
	$manifest_filename = sanitize_file_name((string) ($manifest['artifacts']['manifest']['filename'] ?? basename($manifest_path)));
	$archive_path = $archive_filename !== '' ? wp_normalize_path(trailingslashit($directory) . $archive_filename) : '';
	$installer_path = $installer_filename !== '' ? wp_normalize_path(trailingslashit($directory) . $installer_filename) : '';
	$resolved_manifest_path = $manifest_filename !== '' ? wp_normalize_path(trailingslashit($directory) . $manifest_filename) : $manifest_path;
	$bundle_filename = synchy_get_export_bundle_filename([
		'package_id' => (string) $manifest['package_id'],
		'package_name' => (string) ($manifest['package_name'] ?? $manifest['package_id']),
	]);
	$bundle_path = wp_normalize_path(trailingslashit($directory) . $bundle_filename);

	return [
		'package_id' => (string) $manifest['package_id'],
		'package_name' => (string) ($manifest['package_name'] ?? $manifest['package_id']),
		'created_at' => (string) ($manifest['created_at_gmt'] ?? ''),
		'output_directory' => (string) ($manifest['output_directory'] ?? synchy_display_output_directory($directory)),
		'archive_size' => is_readable($archive_path)
			? (int) filesize($archive_path)
			: (int) ($manifest['artifacts']['archive']['size_bytes'] ?? 0),
		'file_count' => (int) ($manifest['files']['included_count'] ?? 0),
		'file_bytes' => (int) ($manifest['files']['included_bytes'] ?? 0),
		'table_count' => (int) ($manifest['database']['tables'] ?? 0),
		'artifacts' => [
			'archive' => [
				'label' => __('Download archive', 'synchy'),
				'filename' => $archive_filename,
				'path' => $archive_path,
			],
			'installer' => [
				'label' => __('Download installer', 'synchy'),
				'filename' => $installer_filename,
				'path' => $installer_path,
			],
			'manifest' => [
				'label' => __('Download manifest', 'synchy'),
				'filename' => $manifest_filename,
				'path' => $resolved_manifest_path,
			],
			'bundle' => [
				'label' => __('Download Export Bundle', 'synchy'),
				'filename' => $bundle_filename,
				'path' => $bundle_path,
			],
		],
	];
}

/**
 * Every directory an export package might live in — the configured save path, the
 * last export's path, and the standard upload folders. Also the same folders one
 * level up from ABSPATH, so a sub-directory install (…/public_html/new3) still
 * finds packages written by the parent site (…/public_html).
 *
 * @return string[] normalized, de-duplicated, existing directories
 */
function synchy_candidate_export_directories(): array
{
	$dirs = [];
	$options = synchy_get_export_options();
	$dirs[] = synchy_resolve_output_directory_path((string) ($options['output_directory'] ?? ''));

	$last = synchy_get_last_export();

	if (!empty($last['output_directory'])) {
		$dirs[] = synchy_resolve_output_directory_path((string) $last['output_directory']);
	}

	$uploads = wp_get_upload_dir();
	$roots = [
		wp_normalize_path(untrailingslashit((string) ($uploads['basedir'] ?? WP_CONTENT_DIR . '/uploads'))),
		wp_normalize_path(untrailingslashit(WP_CONTENT_DIR)),
		wp_normalize_path(untrailingslashit(dirname(untrailingslashit(ABSPATH)))) . '/wp-content/uploads',
	];

	foreach ($roots as $root) {
		foreach (['synchy-backup', 'synchy-backups', 'synchy-site-sync', 'synchy-export', 'synchy-exports'] as $sub) {
			$dirs[] = $root . '/' . $sub;
		}
	}

	$out = [];

	foreach (array_unique(array_filter($dirs)) as $dir) {
		$dir = wp_normalize_path(untrailingslashit((string) $dir));

		if ($dir !== '' && is_dir($dir) && is_readable($dir)) {
			$out[$dir] = $dir;
		}
	}

	return array_values($out);
}

/**
 * A package's files can move (a site migrated, was copied into a sub-folder, the
 * save path changed). Re-point each artifact to wherever a file of the same name
 * now lives before we decide the export is "gone".
 */
function synchy_relocate_export_entry_artifacts(array $entry): array
{
	$artifacts = is_array($entry['artifacts'] ?? null) ? $entry['artifacts'] : [];

	if ($artifacts === [] || synchy_is_export_record_available($entry)) {
		return $entry;
	}

	$search = synchy_candidate_export_directories();
	$known_dir = '';

	foreach (['archive', 'installer', 'manifest'] as $type) {
		$path = (string) ($artifacts[$type]['path'] ?? '');

		if ($path !== '') {
			$known_dir = wp_normalize_path(dirname($path));
			break;
		}
	}

	if ($known_dir !== '' && !in_array($known_dir, $search, true)) {
		array_unshift($search, $known_dir);
	}

	foreach ($artifacts as $type => $meta) {
		if (!is_array($meta)) {
			continue;
		}

		$filename = (string) ($meta['filename'] ?? ($meta['path'] !== '' ? basename((string) $meta['path']) : ''));

		if ($filename === '' || (!empty($meta['path']) && is_readable((string) $meta['path']))) {
			continue;
		}

		foreach ($search as $dir) {
			$candidate = wp_normalize_path(trailingslashit($dir) . $filename);

			if (is_readable($candidate)) {
				$artifacts[$type]['path'] = $candidate;
				break;
			}
		}
	}

	$entry['artifacts'] = $artifacts;

	return $entry;
}

function synchy_discover_export_history_from_directory(string $directory): array
{
	$directory = wp_normalize_path(untrailingslashit($directory));

	if ($directory === '' || !is_dir($directory) || !is_readable($directory)) {
		return [];
	}

	$matches = glob($directory . '/*-manifest.json');

	if (!is_array($matches) || $matches === []) {
		// glob() is disabled on some shared hosts (Hostinger included). Fall back
		// to scandir so exports are still discoverable.
		$matches = [];
		$entries = @scandir($directory);

		if (is_array($entries)) {
			foreach ($entries as $name) {
				if (substr($name, -14) === '-manifest.json') {
					$matches[] = $directory . '/' . $name;
				}
			}
		}
	}

	$history = [];

	foreach ($matches as $manifest_path) {
		$entry = synchy_build_export_history_entry_from_manifest_path((string) $manifest_path);

		if ($entry !== []) {
			$history[] = $entry;
		}
	}

	usort(
		$history,
		static function (array $a, array $b): int {
			return strcmp((string) ($b['created_at'] ?? ''), (string) ($a['created_at'] ?? ''));
		}
	);

	return $history;
}

function synchy_discover_export_history(): array
{
	$history = [];

	foreach (synchy_candidate_export_directories() as $directory) {
		$history = array_merge($history, synchy_discover_export_history_from_directory((string) $directory));
	}

	return $history;
}

function synchy_update_export_history(array $history): array
{
	$history = array_values($history);
	update_option(SYNCHY_EXPORT_HISTORY_OPTION, $history, false);

	$latest = $history[0] ?? [];

	if ($latest === []) {
		delete_option(SYNCHY_LAST_EXPORT_OPTION);
	} else {
		update_option(SYNCHY_LAST_EXPORT_OPTION, $latest, false);
	}

	return $history;
}

function synchy_get_export_history(): array
{
	$stored = get_option(SYNCHY_EXPORT_HISTORY_OPTION, []);
	$history = is_array($stored) ? $stored : [];
	$changed = !is_array($stored);
	$last_export = synchy_get_last_export();

	if ($last_export !== [] && !synchy_export_history_contains_package($history, (string) ($last_export['package_id'] ?? ''))) {
		array_unshift($history, $last_export);
		$changed = true;
	}

	foreach (synchy_discover_export_history() as $entry) {
		if (!synchy_export_history_contains_package($history, (string) ($entry['package_id'] ?? ''))) {
			$history[] = $entry;
			$changed = true;
		}
	}

	$normalized = [];
	$seen = [];

	foreach ($history as $entry) {
		if (!is_array($entry)) {
			$changed = true;
			continue;
		}

		$package_id = trim((string) ($entry['package_id'] ?? ''));

		if ($package_id === '' || isset($seen[$package_id])) {
			$changed = true;
			continue;
		}

		// A package whose files are not where the record says can still have moved
		// (site copied into a sub-folder, save path changed). Try to re-point its
		// artifacts to wherever the files are now. Only when that also fails do we
		// keep the entry as "unavailable" — we never silently delete it, so the
		// list the admin has always seen stays visible.
		if (!synchy_is_export_record_available($entry)) {
			$relocated = synchy_relocate_export_entry_artifacts($entry);

			if ($relocated !== $entry) {
				$entry = $relocated;
				$changed = true;
			}
		}

		$seen[$package_id] = true;
		$normalized[] = $entry;
	}

	$latest_package_id = (string) ($last_export['package_id'] ?? '');
	$current_latest_package_id = (string) (($normalized[0] ?? [])['package_id'] ?? '');

	if ($changed || $latest_package_id !== $current_latest_package_id) {
		return synchy_update_export_history($normalized);
	}

	return $normalized;
}

function synchy_maybe_send_export_complete_email(array $export): void
{
	$options = synchy_get_export_options();

	if (empty($options['notify_email_enabled'])) {
		return;
	}

	$to = (string) ($options['notify_email_address'] ?? '');
	$to = $to !== '' ? $to : (string) get_option('admin_email');

	if (!is_email($to)) {
		return;
	}

	$size_mb = round((int) ($export['archive_size'] ?? 0) / 1048576, 2);
	$subject = sprintf(
		/* translators: %s: site name */
		__('[%s] Backup export complete', 'synchy'),
		get_bloginfo('name')
	);
	$body = sprintf(
		/* translators: 1: package name, 2: file count, 3: table count, 4: archive size in MB, 5: site URL */
		__("A Backup & Restore export just finished on %5\$s.\n\nPackage: %1\$s\nFiles: %2\$s\nDatabase tables: %3\$s\nArchive size: %4\$s MB\n\nDownload it from the Export tab in wp-admin.", 'synchy'),
		(string) ($export['package_name'] ?? ''),
		number_format_i18n((int) ($export['file_count'] ?? 0)),
		number_format_i18n((int) ($export['table_count'] ?? 0)),
		number_format_i18n($size_mb, 2),
		home_url('/')
	);

	wp_mail($to, $subject, $body);
}

function synchy_record_export_history(array $record): array
{
	$package_id = (string) ($record['package_id'] ?? '');

	if ($package_id === '') {
		return synchy_get_export_history();
	}

	$history = array_values(
		array_filter(
			synchy_get_export_history(),
			static fn(array $entry): bool => (string) ($entry['package_id'] ?? '') !== $package_id
		)
	);

	array_unshift($history, $record);

	return synchy_update_export_history($history);
}

function synchy_find_export_history_item(string $package_id): array
{
	foreach (synchy_get_export_history() as $entry) {
		if (($entry['package_id'] ?? '') === $package_id) {
			return $entry;
		}
	}

	return [];
}

function synchy_delete_export_history_item(string $package_id)
{
	$history = synchy_get_export_history();
	$entry = [];
	$remaining = [];

	foreach ($history as $item) {
		if ($entry === [] && ($item['package_id'] ?? '') === $package_id) {
			$entry = $item;
			continue;
		}

		$remaining[] = $item;
	}

	if ($entry === []) {
		return new WP_Error('synchy_export_missing', __('That Synchy export is no longer available.', 'synchy'));
	}

	$deleted_files = 0;
	$artifacts = isset($entry['artifacts']) && is_array($entry['artifacts']) ? $entry['artifacts'] : [];

	foreach ($artifacts as $artifact) {
		$path = wp_normalize_path((string) ($artifact['path'] ?? ''));

		if ($path === '' || !file_exists($path)) {
			continue;
		}

		if (!is_file($path)) {
			continue;
		}

		if (@unlink($path) === false) {
			return new WP_Error(
				'synchy_export_delete_failed',
				sprintf(
					/* translators: %s: file path */
					__('Synchy could not delete %s from the export history.', 'synchy'),
					$path
				)
			);
		}

		$deleted_files++;
	}

	synchy_update_export_history($remaining);

	return [
		'package_id' => $package_id,
		'package_name' => (string) ($entry['package_name'] ?? $package_id),
		'deleted_files' => $deleted_files,
	];
}

function synchy_update_export_job(array $job): array
{
	update_option(SYNCHY_EXPORT_JOB_OPTION, $job, false);

	return $job;
}

function synchy_get_export_job(): array
{
	$value = get_option(SYNCHY_EXPORT_JOB_OPTION, []);

	return is_array($value) ? $value : [];
}

function synchy_get_running_export_job(): array
{
	$job = synchy_get_export_job();

	if (($job['status'] ?? '') !== 'running') {
		return [];
	}

	return $job;
}

function synchy_absolute_to_relative(string $absolute_path, ?string $root = null): string
{
	$root = $root === null ? wp_normalize_path(untrailingslashit(ABSPATH)) : wp_normalize_path(untrailingslashit($root));
	$absolute_path = wp_normalize_path($absolute_path);

	if ($absolute_path === $root) {
		return '';
	}

	$prefix = $root . '/';

	if (!str_starts_with($absolute_path, $prefix)) {
		return synchy_normalize_relative_path($absolute_path);
	}

	return synchy_normalize_relative_path(substr($absolute_path, strlen($prefix)));
}

function synchy_is_absolute_path(string $path): bool
{
	return (bool) preg_match('#^([A-Za-z]:)?/#', wp_normalize_path($path));
}

function synchy_is_path_within(string $path, string $root): bool
{
	$path = wp_normalize_path(untrailingslashit($path));
	$root = wp_normalize_path(untrailingslashit($root));

	return $path === $root || str_starts_with($path . '/', $root . '/');
}

function synchy_resolve_output_directory_path(string $path)
{
	$path = synchy_sanitize_output_directory($path);

	if ($path === '') {
		$path = synchy_get_default_output_directory();
	}

	if (synchy_is_absolute_path($path)) {
		return wp_normalize_path(untrailingslashit($path));
	}

	return wp_normalize_path(untrailingslashit(trailingslashit(ABSPATH) . ltrim($path, '/')));
}

function synchy_display_output_directory(string $absolute_path): string
{
	$root = wp_normalize_path(untrailingslashit(ABSPATH));
	$absolute_path = wp_normalize_path(untrailingslashit($absolute_path));

	if (synchy_is_path_within($absolute_path, $root)) {
		$relative = synchy_absolute_to_relative($absolute_path, $root);

		return $relative === '' ? './' : trailingslashit($relative);
	}

	return trailingslashit($absolute_path);
}

function synchy_get_effective_exclude_patterns(array $options, string $output_directory_abs = ''): array
{
	$groups = synchy_get_export_filter_groups();
	$patterns = [];

	foreach ($groups as $key => $group) {
		if (empty($options[$key])) {
			continue;
		}

		foreach ($group['patterns'] as $pattern) {
			$patterns[] = synchy_normalize_relative_path($pattern);
		}
	}

	$custom = preg_split('/\r\n|\r|\n/', (string) ($options['custom_excludes'] ?? '')) ?: [];

	foreach ($custom as $pattern) {
		$pattern = synchy_normalize_relative_path($pattern);

		if ($pattern !== '') {
			$patterns[] = $pattern;
		}
	}

	if ($output_directory_abs !== '') {
		$root = wp_normalize_path(untrailingslashit(ABSPATH));
		$output_directory_abs = wp_normalize_path(untrailingslashit($output_directory_abs));

		if (synchy_is_path_within($output_directory_abs, $root)) {
			$patterns[] = trailingslashit(synchy_absolute_to_relative($output_directory_abs, $root));
		}
	}

	// Machine-specific DDEV configuration must never travel to another site.
	$patterns[] = 'wp-config-ddev.php';
	$patterns[] = 'wp-content/uploads/synchy-temp/';

	return array_values(array_unique(array_filter($patterns)));
}

function synchy_path_matches_pattern(string $relative_path, string $pattern, bool $is_dir): bool
{
	$relative_path = synchy_normalize_relative_path($relative_path);
	$pattern = synchy_normalize_relative_path($pattern);

	if ($relative_path === '' || $pattern === '') {
		return false;
	}

	$basename = wp_basename($relative_path);
	$is_prefix_pattern = str_ends_with($pattern, '/');
	$has_glob = strpbrk($pattern, '*?[') !== false;

	if ($is_prefix_pattern) {
		$prefix = rtrim($pattern, '/');

		return $relative_path === $prefix || str_starts_with($relative_path . '/', $prefix . '/');
	}

	if ($has_glob) {
		return fnmatch($pattern, $relative_path, FNM_PATHNAME) || fnmatch($pattern, $basename);
	}

	if (strpos($pattern, '/') === false) {
		if ($basename === $pattern) {
			return true;
		}

		return $is_dir && $relative_path === $pattern;
	}

	return $relative_path === $pattern;
}

function synchy_should_exclude_relative_path(string $relative_path, array $patterns, bool $is_dir): bool
{
	foreach ($patterns as $pattern) {
		if (synchy_path_matches_pattern($relative_path, (string) $pattern, $is_dir)) {
			return true;
		}
	}

	return false;
}

function synchy_collect_export_files(array $exclude_patterns)
{
	$root = wp_normalize_path(untrailingslashit(ABSPATH));

	try {
		$directory = new RecursiveDirectoryIterator(
			$root,
			FilesystemIterator::SKIP_DOTS | FilesystemIterator::CURRENT_AS_FILEINFO
		);
		$filter = new RecursiveCallbackFilterIterator(
			$directory,
			static function (SplFileInfo $current) use ($exclude_patterns, $root): bool {
				$absolute = wp_normalize_path($current->getPathname());
				$relative = synchy_absolute_to_relative($absolute, $root);

				if ($relative === '') {
					return true;
				}

				if ($current->isLink()) {
					return false;
				}

				return !synchy_should_exclude_relative_path($relative, $exclude_patterns, $current->isDir());
			}
		);
		$iterator = new RecursiveIteratorIterator($filter, RecursiveIteratorIterator::LEAVES_ONLY);
	} catch (UnexpectedValueException $exception) {
		return new WP_Error('synchy_iterator_failed', $exception->getMessage());
	}

	$files = [];
	$total_bytes = 0;

	foreach ($iterator as $file) {
		if (!$file instanceof SplFileInfo || !$file->isFile()) {
			continue;
		}

		$absolute = wp_normalize_path($file->getPathname());

		if (!is_readable($absolute)) {
			return new WP_Error('synchy_unreadable_file', sprintf(__('Synchy could not read %s while building the export.', 'synchy'), $absolute));
		}

		$relative = synchy_absolute_to_relative($absolute, $root);
		$size = (int) $file->getSize();

		$files[] = [
			'absolute' => $absolute,
			'relative' => $relative,
			'size' => $size,
		];

		$total_bytes += $size;
	}

	return [
		'files' => $files,
		'count' => count($files),
		'bytes' => $total_bytes,
	];
}

function synchy_get_zip_batch_size(): int
{
	$batch_size = (int) apply_filters('synchy_export_zip_batch_size', 500);

	return max(100, $batch_size);
}

function synchy_get_zip_build_mode(): string
{
	$mode = (string) apply_filters('synchy_export_zip_build_mode', 'continuous');

	return $mode === 'batched' ? 'batched' : 'continuous';
}

function synchy_get_zip_progress_update_interval(): int
{
	$interval = (int) apply_filters('synchy_export_zip_progress_update_interval', 500);

	return max(100, $interval);
}

function synchy_should_store_without_compression(string $relative_path): bool
{
	$extension = strtolower((string) pathinfo($relative_path, PATHINFO_EXTENSION));

	if ($extension === '') {
		return false;
	}

	$stored_extensions = [
		'7z',
		'avif',
		'bz2',
		'gif',
		'gz',
		'heic',
		'heif',
		'ico',
		'jpeg',
		'jpg',
		'mov',
		'mp3',
		'mp4',
		'pdf',
		'png',
		'rar',
		'svgz',
		'webm',
		'webp',
		'woff',
		'woff2',
		'zip',
	];

	return in_array($extension, $stored_extensions, true);
}

function synchy_maybe_optimize_zip_entry(ZipArchive $zip, string $relative_path): void
{
	if (!method_exists($zip, 'setCompressionName')) {
		return;
	}

	if (!synchy_should_store_without_compression($relative_path)) {
		return;
	}

	@$zip->setCompressionName($relative_path, ZipArchive::CM_STORE);
}

function synchy_get_export_zip_progress(int $cursor, int $total): int
{
	if ($total <= 0) {
		return 95;
	}

	return (int) floor(35 + (60 * ($cursor / $total)));
}

function synchy_get_export_zip_message(int $cursor, int $total): string
{
	return sprintf(
		/* translators: 1: current file count, 2: total file count */
		__('Added %1$s of %2$s files to the archive.', 'synchy'),
		number_format_i18n($cursor),
		number_format_i18n($total)
	);
}

function synchy_finalize_export_job(array $job): array
{
	$manifest = synchy_build_manifest($job);
	$manifest_path = (string) $job['artifact_paths']['manifest'];
	$installer_path = (string) $job['artifact_paths']['installer'];
	$manifest_json = wp_json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);

	if ($manifest_json === false || file_put_contents($manifest_path, $manifest_json) === false) {
		return synchy_mark_export_job_error($job, __('Synchy could not write the manifest file.', 'synchy'));
	}

	$installer_contents = synchy_generate_installer_contents($manifest);

	if ($installer_contents === '' || file_put_contents($installer_path, $installer_contents) === false) {
		return synchy_mark_export_job_error($job, __('Synchy could not write the installer file.', 'synchy'));
	}

	synchy_rrmdir((string) $job['temp_dir']);

	$last_export = [
		'package_id' => $job['package_id'],
		'package_name' => $job['package_name'],
		'created_at' => gmdate('c'),
		'output_directory' => $job['output_directory'],
		'archive_size' => (int) filesize((string) $job['artifact_paths']['archive']),
		'file_count' => (int) $job['file_count'],
		'file_bytes' => (int) $job['file_bytes'],
		'table_count' => (int) $job['table_count'],
		'artifacts' => [
			'archive' => [
				'label' => __('Download archive', 'synchy'),
				'filename' => $job['artifact_names']['archive'],
				'path' => $job['artifact_paths']['archive'],
			],
			'installer' => [
				'label' => __('Download installer', 'synchy'),
				'filename' => $job['artifact_names']['installer'],
				'path' => $job['artifact_paths']['installer'],
			],
			'manifest' => [
				'label' => __('Download manifest', 'synchy'),
				'filename' => $job['artifact_names']['manifest'],
				'path' => $job['artifact_paths']['manifest'],
			],
		],
	];
	$bundle = synchy_build_export_download_bundle($last_export);

	if (is_wp_error($bundle)) {
		return synchy_mark_export_job_error($job, $bundle->get_error_message());
	}

	$last_export['artifacts']['bundle'] = $bundle;

	synchy_record_export_history($last_export);
	synchy_maybe_send_export_complete_email($last_export);
	synchy_set_notice(
		'success',
		sprintf(
			/* translators: %s: export package name */
			__('Full export complete. %s is ready to download.', 'synchy'),
			$job['package_name']
		)
	);

	$job['status'] = 'complete';
	$job['phase'] = 'complete';
	$job['message'] = __('Export complete. Refreshing the page with download links.', 'synchy');
	$job['progress'] = 100;

	return synchy_update_export_job($job);
}

function synchy_process_export_zip_in_batches(array $job, array $files): array
{
	$cursor = (int) $job['cursor'];
	$total = count($files);
	$batch_size = synchy_get_zip_batch_size();
	$batch_end = min($cursor + $batch_size, $total);
	$archive_path = (string) $job['artifact_paths']['archive'];
	$flags = $cursor === 0 ? ZipArchive::CREATE | ZipArchive::OVERWRITE : ZipArchive::CREATE;
	$zip = new ZipArchive();
	$open_result = $zip->open($archive_path, $flags);

	if ($open_result !== true) {
		return synchy_mark_export_job_error($job, __('Synchy could not open the export archive for writing.', 'synchy'));
	}

	if ($cursor === 0 && empty($job['options']['skip_database']) && !$zip->addFile((string) $job['database_path'], 'synchy/database.sql')) {
		$zip->close();
		return synchy_mark_export_job_error($job, __('Synchy could not add the database dump to the export archive.', 'synchy'));
	}

	for ($index = $cursor; $index < $batch_end; $index++) {
		$file = $files[$index];
		$relative_path = (string) $file['relative'];

		if (!$zip->addFile((string) $file['absolute'], $relative_path)) {
			$zip->close();
			return synchy_mark_export_job_error($job, sprintf(__('Synchy could not add %s to the archive.', 'synchy'), $relative_path));
		}

		synchy_maybe_optimize_zip_entry($zip, $relative_path);
	}

	$zip->close();
	$cursor = $batch_end;
	$job['cursor'] = $cursor;
	$job['progress'] = synchy_get_export_zip_progress($cursor, $total);

	if ($cursor >= $total) {
		$job['phase'] = 'finalizing';
		$job['message'] = __('Writing the manifest and installer files.', 'synchy');
		$job['progress'] = 96;

		return synchy_finalize_export_job($job);
	}

	$job['message'] = synchy_get_export_zip_message($cursor, $total);

	return synchy_update_export_job($job);
}

function synchy_process_export_zip_continuously(array $job, array $files): array
{
	$cursor = (int) $job['cursor'];
	$total = count($files);
	$archive_path = (string) $job['artifact_paths']['archive'];
	$flags = $cursor === 0 ? ZipArchive::CREATE | ZipArchive::OVERWRITE : ZipArchive::CREATE;
	$zip = new ZipArchive();
	$open_result = $zip->open($archive_path, $flags);

	if ($open_result !== true) {
		return synchy_mark_export_job_error($job, __('Synchy could not open the export archive for writing.', 'synchy'));
	}

	if ($cursor === 0 && empty($job['options']['skip_database']) && !$zip->addFile((string) $job['database_path'], 'synchy/database.sql')) {
		$zip->close();
		return synchy_mark_export_job_error($job, __('Synchy could not add the database dump to the export archive.', 'synchy'));
	}

	$progress_interval = synchy_get_zip_progress_update_interval();

	for ($index = $cursor; $index < $total; $index++) {
		$file = $files[$index];
		$relative_path = (string) $file['relative'];

		if (!$zip->addFile((string) $file['absolute'], $relative_path)) {
			$zip->close();
			return synchy_mark_export_job_error($job, sprintf(__('Synchy could not add %s to the archive.', 'synchy'), $relative_path));
		}

		synchy_maybe_optimize_zip_entry($zip, $relative_path);

		$cursor = $index + 1;

		if ($cursor < $total && $cursor % $progress_interval === 0) {
			$job['cursor'] = $cursor;
			$job['progress'] = synchy_get_export_zip_progress($cursor, $total);
			$job['message'] = synchy_get_export_zip_message($cursor, $total);
			synchy_update_export_job($job);
		}
	}

	$close_result = $zip->close();

	if ($close_result !== true) {
		return synchy_mark_export_job_error($job, __('Synchy could not finish writing the export archive.', 'synchy'));
	}

	$job['cursor'] = $total;
	$job['progress'] = 96;
	$job['phase'] = 'finalizing';
	$job['message'] = __('Writing the manifest and installer files.', 'synchy');

	return synchy_finalize_export_job($job);
}

function synchy_process_export_zip_phase(array $job): array
{
	$files = synchy_get_export_file_manifest($job);

	if ($files === []) {
		return synchy_mark_export_job_error($job, __('Synchy could not load the file list for this export.', 'synchy'));
	}

	if (synchy_get_zip_build_mode() === 'batched') {
		return synchy_process_export_zip_in_batches($job, $files);
	}

	return synchy_process_export_zip_continuously($job, $files);
}

function synchy_sql_escape_string(string $value): string
{
	return strtr(
		$value,
		[
			'\\' => '\\\\',
			"\0" => '\\0',
			"\n" => '\\n',
			"\r" => '\\r',
			"'" => "\\'",
			"\x1a" => '\\Z',
		]
	);
}

function synchy_sql_value($value): string
{
	if ($value === null) {
		return 'NULL';
	}

	if (is_bool($value)) {
		return $value ? '1' : '0';
	}

	return "'" . synchy_sql_escape_string((string) $value) . "'";
}

/**
 * Whether a setting, meta or JSON key name holds an API key or other credential. Anchored at the
 * end of the name so labels, expiry times and identifiers (finding_key, token_expires_at,
 * password_reset_subject) are left alone.
 */
function synchy_is_secret_name(string $name): bool
{
	$name = (string) preg_replace('/([a-z0-9])([A-Z])/', '$1_$2', $name);
	$name = trim(strtolower((string) preg_replace('/[^A-Za-z0-9]+/', '_', $name)), '_');

	$is_secret = (bool) preg_match(
		'/(^|_)('
		. '(api|secret|private|access|consumer|license|licence|encryption|auth|client|signing|webhook|publishable|site|app|application|cloudflare|maps|jwt|hmac|rest|live|test)_?key'
		. '|apikey|secret|hmac|bearer|token|(access|refresh|auth|api|bearer)_tokens'
		. '|password|passwd|passphrase|pwd|(smtp|mail|imap|db|database|user|app|ftp|sftp|proxy|auth)_?pass|bypass_code'
		. '|credentials?|service_account(_json)?|webhook_url|access_url'
		. ')(_\d+)?$/',
		$name
	);

	return (bool) apply_filters('synchy_is_secret_name', $is_secret, $name);
}

function synchy_is_secret_value(string $value): bool
{
	return (bool) preg_match(
		'/^\s*(ajenc\d+:|(sk|rk|pk)_(live|test)_|whsec_|sk-[A-Za-z0-9_-]{20}|AIza[A-Za-z0-9_-]{30}|gh[pousr]_[A-Za-z0-9]{20}|github_pat_|xox[abeprs]-|SG\.[A-Za-z0-9_-]{10}|(AKIA|ASIA)[A-Z0-9]{16}|-----BEGIN [A-Z ]*PRIVATE KEY|eyJ[A-Za-z0-9_-]+\.eyJ)/',
		$value
	);
}

/**
 * Blanks credentials in a value, descending into arrays, JSON and serialized data. Structure and
 * non-secret settings are kept, and anything without a secret is returned byte-for-byte unchanged.
 */
function synchy_redact_secrets($value, bool $secret = false)
{
	if (is_array($value) || $value instanceof stdClass) {
		$result = $value;

		foreach ((array) $value as $key => $item) {
			$clean = synchy_redact_secrets($item, $secret || (is_string($key) && synchy_is_secret_name($key)));

			if (is_array($result)) {
				$result[$key] = $clean;
			} elseif ($clean !== $item) {
				// Copy on first change: the caller compares against the original object.
				$result = $result === $value ? clone $value : $result;
				$result->{$key} = $clean;
			}
		}

		return $result;
	}

	if (is_object($value)) {
		// Incomplete class instances cannot be edited, so drop the object if it holds a secret.
		$properties = [];

		foreach ((array) $value as $key => $item) {
			// Private/protected property names are stored as "\0Class\0name".
			$parts = explode("\0", (string) $key);
			$properties[(string) end($parts)] = $item;
		}

		return synchy_redact_secrets($properties, $secret) === $properties ? $value : '';
	}

	if (is_int($value) || is_float($value)) {
		return $secret && strlen((string) $value) > 3 ? '' : $value;
	}

	if (!is_string($value) || $value === '') {
		return $value;
	}

	if (synchy_is_secret_value($value)) {
		return '';
	}

	if (is_serialized($value)) {
		$data = @unserialize(trim($value), ['allowed_classes' => ['stdClass']]);

		if ($data === false && trim($value) !== 'b:0;') {
			// Unreadable to WordPress as well; do not ship it if it could hold a credential.
			return $secret || preg_match('/key|secret|token|pass|credential|ajenc\d/i', $value) ? '' : $value;
		}

		$clean = synchy_redact_secrets($data, $secret);

		return $clean === $data ? $value : serialize($clean);
	}

	if (preg_match('/^\s*[\[{]/', $value)) {
		$data = json_decode($value, false, 512, JSON_BIGINT_AS_STRING);

		if (is_array($data) || is_object($data)) {
			$clean = synchy_redact_secrets($data, $secret);

			return $clean === $data ? $value : (string) wp_json_encode($clean, JSON_UNESCAPED_SLASHES);
		}
	}

	// On/off switches such as "disable_password" are settings, not credentials.
	if ($secret && !in_array(strtolower(trim($value)), ['0', '1', 'yes', 'no', 'on', 'off', 'true', 'false'], true)) {
		return '';
	}

	return $value;
}

/**
 * Tables holding nothing but issued API credentials: structure is exported, rows are not.
 */
function synchy_is_api_credential_table(string $table): bool
{
	return (bool) preg_match('/(woocommerce_api_keys|lifterlms_api_keys|ajwpai_tokens)$/', $table);
}

/**
 * Returns the row with API keys blanked, or null when the whole row should be left out.
 *
 * @param string[] $unique_columns Columns that need distinct values for the import to succeed.
 */
function synchy_redact_export_row(string $table, array $row, array $unique_columns): ?array
{
	global $wpdb;

	if ($table === $wpdb->users) {
		return $row; // Login password hashes are needed to sign in after a restore.
	}

	$name_column = isset($row['option_name']) ? 'option_name' : (isset($row['meta_key']) ? 'meta_key' : '');
	$name = $name_column === '' ? '' : (string) $row[$name_column];

	// Transients are rebuilt on demand and can cache tokens or raw API responses; token
	// registries list tokens this site issued.
	if ($name_column === 'option_name' && preg_match('/^_(site_)?transient_|_token_registry$/', $name)) {
		return null;
	}

	if ($table === $wpdb->usermeta) {
		if (in_array($name, ['session_tokens', '_application_passwords'], true)) {
			return null;
		}

		// Two-factor enrolment is login data, like the password hash.
		if (preg_match('/tfa|2fa|totp|two_?factor/i', $name)) {
			return $row;
		}
	}

	$name_is_secret = $name !== '' && synchy_is_secret_name($name);

	foreach ($row as $column => $value) {
		if (!is_string($value) || $value === '' || $column === $name_column) {
			continue;
		}

		$is_value_column = in_array($column, ['option_value', 'meta_value', 'value'], true);
		// Plain "token" columns are per-record share/tracking links, and post_password protects
		// a page; neither is an API key.
		$secret = $is_value_column
			? $name_is_secret
			: !in_array($column, ['token', 'tracking_token', 'post_password'], true) && synchy_is_secret_name((string) $column);
		$clean = synchy_redact_secrets($value, $secret);

		if ($clean !== $value) {
			$row[$column] = in_array($column, $unique_columns, true) ? wp_generate_password(20, false, false) : $clean;
		}
	}

	return $row;
}

function synchy_write_database_dump(string $file_path, bool $strip_api_keys = true)
{
	global $wpdb;

	$handle = fopen($file_path, 'wb');

	if ($handle === false) {
		return new WP_Error('synchy_db_dump_open_failed', __('Synchy could not create the SQL dump file.', 'synchy'));
	}

	$write = static function ($content) use ($handle): void {
		fwrite($handle, (string) $content);
	};

	$write("-- Synchy SQL Dump\n");
	$write('-- Site: ' . home_url('/') . "\n");
	$write('-- Generated: ' . gmdate('c') . "\n\n");
	$write("SET SQL_MODE = 'NO_AUTO_VALUE_ON_ZERO';\n");
	$write("SET FOREIGN_KEY_CHECKS = 0;\n\n");

	$tables = $wpdb->get_results('SHOW FULL TABLES', ARRAY_N);

	if (!is_array($tables)) {
		fclose($handle);

		return new WP_Error('synchy_db_tables_failed', __('Synchy could not read the database table list.', 'synchy'));
	}

	$table_count = 0;

	foreach ($tables as $table_row) {
		$table = isset($table_row[0]) ? (string) $table_row[0] : '';
		$type = strtoupper((string) ($table_row[1] ?? 'BASE TABLE'));

		if ($table === '') {
			continue;
		}

		$table_name = str_replace('`', '``', $table);
		$table_count++;

		if ($type === 'VIEW') {
			$create_view = $wpdb->get_row("SHOW CREATE VIEW `{$table_name}`", ARRAY_N);

			if (!is_array($create_view) || empty($create_view[1])) {
				fclose($handle);

				return new WP_Error('synchy_db_view_failed', sprintf(__('Synchy could not export the database view %s.', 'synchy'), $table));
			}

			$write("-- View: {$table}\n");
			$write("DROP VIEW IF EXISTS `{$table_name}`;\n");
			$write($create_view[1] . ";\n\n");
			continue;
		}

		$create_table = $wpdb->get_row("SHOW CREATE TABLE `{$table_name}`", ARRAY_N);

		if (!is_array($create_table) || empty($create_table[1])) {
			fclose($handle);

			return new WP_Error('synchy_db_create_failed', sprintf(__('Synchy could not export the table definition for %s.', 'synchy'), $table));
		}

		$write("-- Table: {$table}\n");
		$write("DROP TABLE IF EXISTS `{$table_name}`;\n");
		$write($create_table[1] . ";\n\n");

		$total_rows = (int) $wpdb->get_var("SELECT COUNT(*) FROM `{$table_name}`");

		if ($total_rows < 1) {
			$write("\n");
			continue;
		}

		if ($strip_api_keys && synchy_is_api_credential_table($table)) {
			$write("\n");
			continue;
		}

		$unique_columns = [];

		if ($strip_api_keys) {
			foreach ((array) $wpdb->get_results("SHOW INDEX FROM `{$table_name}` WHERE Non_unique = 0", ARRAY_A) as $index) {
				$unique_columns[] = (string) ($index['Column_name'] ?? '');
			}
		}

		$limit = 250;

		for ($offset = 0; $offset < $total_rows; $offset += $limit) {
			$query = $wpdb->prepare("SELECT * FROM `{$table_name}` LIMIT %d OFFSET %d", $limit, $offset);
			$rows = $wpdb->get_results($query, ARRAY_A);

			if (!is_array($rows)) {
				fclose($handle);

				return new WP_Error('synchy_db_rows_failed', sprintf(__('Synchy could not read rows from %s.', 'synchy'), $table));
			}

			foreach ($rows as $row) {
				if ($strip_api_keys) {
					$row = synchy_redact_export_row($table, $row, $unique_columns);

					if ($row === null) {
						continue;
					}
				}

				$columns = array_map(
					static fn(string $column): string => '`' . str_replace('`', '``', $column) . '`',
					array_keys($row)
				);
				$values = array_map('synchy_sql_value', array_values($row));

				$write(
					'INSERT INTO `' . $table_name . '` (' . implode(', ', $columns) . ') VALUES (' . implode(', ', $values) . ");\n"
				);
			}
		}

		$write("\n");
	}

	$write("SET FOREIGN_KEY_CHECKS = 1;\n");
	fclose($handle);

	return [
		'tables' => $table_count,
		'size' => (int) filesize($file_path),
	];
}

function synchy_rrmdir(string $path): void
{
	if (!file_exists($path)) {
		return;
	}

	if (is_file($path) || is_link($path)) {
		@unlink($path);
		return;
	}

	$items = scandir($path);

	if (!is_array($items)) {
		return;
	}

	foreach ($items as $item) {
		if ($item === '.' || $item === '..') {
			continue;
		}

		synchy_rrmdir($path . DIRECTORY_SEPARATOR . $item);
	}

	@rmdir($path);
}

function synchy_export_phase_label(string $phase): string
{
	return match ($phase) {
		'queued' => __('Queued', 'synchy'),
		'dumping_database' => __('Database', 'synchy'),
		'scanning_files' => __('Scanning Files', 'synchy'),
		'zipping_files' => __('Building Archive', 'synchy'),
		'finalizing' => __('Finalizing', 'synchy'),
		'complete' => __('Complete', 'synchy'),
		'error' => __('Error', 'synchy'),
		default => __('Preparing', 'synchy'),
	};
}

function synchy_get_export_stage_definitions(): array
{
	return [
		'queued' => [
			'label' => __('Prepare Job', 'synchy'),
			'description' => __('Set up the temporary workspace and package files.', 'synchy'),
		],
		'dumping_database' => [
			'label' => __('Export Database', 'synchy'),
			'description' => __('Write the SQL dump that goes inside the package.', 'synchy'),
		],
		'scanning_files' => [
			'label' => __('Scan Files', 'synchy'),
			'description' => __('Index the WordPress files that belong in the export.', 'synchy'),
		],
		'zipping_files' => [
			'label' => __('Build Archive', 'synchy'),
			'description' => __('Add the database dump and site files into the zip archive.', 'synchy'),
		],
		'finalizing' => [
			'label' => __('Write Installer', 'synchy'),
			'description' => __('Generate installer.php and the manifest for this package.', 'synchy'),
		],
		'complete' => [
			'label' => __('Export Ready', 'synchy'),
			'description' => __('The package is complete and ready to download.', 'synchy'),
		],
	];
}

function synchy_get_export_stage_order(): array
{
	return array_keys(synchy_get_export_stage_definitions());
}

function synchy_get_export_stage_index(string $phase): int
{
	$order = synchy_get_export_stage_order();
	$index = array_search($phase, $order, true);

	return $index === false ? -1 : (int) $index;
}

function synchy_get_export_stage_items(array $job): array
{
	$definitions = synchy_get_export_stage_definitions();
	$status = (string) ($job['status'] ?? '');
	$phase = (string) ($job['phase'] ?? '');
	$active_phase = $status === 'error' ? (string) ($job['last_phase'] ?? '') : $phase;
	$active_index = synchy_get_export_stage_index($active_phase);
	$items = [];

	foreach ($definitions as $stage_key => $definition) {
		$index = synchy_get_export_stage_index($stage_key);
		$state = 'pending';

		if ($status === 'complete') {
			$state = 'complete';
		} elseif ($status === 'error') {
			if ($active_index >= 0 && $index < $active_index) {
				$state = 'complete';
			} elseif ($active_index >= 0 && $index === $active_index) {
				$state = 'error';
			}
		} elseif ($status === 'running') {
			if ($active_index >= 0 && $index < $active_index) {
				$state = 'complete';
			} elseif ($active_index >= 0 && $index === $active_index) {
				$state = 'active';
			}
		}

		$items[] = [
			'key' => $stage_key,
			'label' => (string) $definition['label'],
			'description' => (string) $definition['description'],
			'state' => $state,
		];
	}

	return $items;
}

function synchy_build_job_response(array $job): array
{
	if ($job === []) {
		return [
			'stages' => synchy_get_export_stage_items([]),
		];
	}
	
	return [
		'id' => (string) ($job['job_id'] ?? ''),
		'packageId' => (string) ($job['package_id'] ?? ''),
		'packageName' => (string) ($job['package_name'] ?? ''),
		'status' => (string) ($job['status'] ?? ''),
		'phase' => (string) ($job['phase'] ?? ''),
		'phaseLabel' => synchy_export_phase_label((string) ($job['phase'] ?? 'queued')),
		'message' => (string) ($job['message'] ?? ''),
		'progress' => (int) round((float) ($job['progress'] ?? 0)),
		'fileCount' => (int) ($job['file_count'] ?? 0),
		'fileCursor' => (int) ($job['cursor'] ?? 0),
		'fileBytes' => (int) ($job['file_bytes'] ?? 0),
		'outputDirectory' => (string) ($job['output_directory'] ?? ''),
		'artifactNames' => $job['artifact_names'] ?? [],
		'stages' => synchy_get_export_stage_items($job),
	];
}

function synchy_site_sync_phase_label(string $phase): string
{
	return match ($phase) {
		'testing_connection' => __('Testing Connection', 'synchy'),
		'starting_export' => __('Preparing Export', 'synchy'),
		'exporting_package' => __('Building Package', 'synchy'),
		'starting_remote_session' => __('Starting Destination Session', 'synchy'),
		'uploading_archive' => __('Uploading Archive', 'synchy'),
		'uploading_installer' => __('Uploading Installer', 'synchy'),
		'uploading_manifest' => __('Uploading Manifest', 'synchy'),
		'finalizing_remote_package' => __('Finalizing Package', 'synchy'),
		'complete' => __('Complete', 'synchy'),
		'error' => __('Error', 'synchy'),
		default => __('Preparing', 'synchy'),
	};
}

function synchy_get_site_sync_stage_definitions(): array
{
	return [
		'testing_connection' => [
			'label' => __('Verify Connection', 'synchy'),
			'description' => __('Authenticate with the destination WordPress site before any package work starts.', 'synchy'),
		],
		'starting_export' => [
			'label' => __('Prepare Package', 'synchy'),
			'description' => __('Set up the full export job.', 'synchy'),
		],
		'exporting_package' => [
			'label' => __('Build Package', 'synchy'),
			'description' => __('Run the full Backup & Restore export that produces the zip and installer.', 'synchy'),
		],
		'starting_remote_session' => [
			'label' => __('Open Destination Session', 'synchy'),
			'description' => __('Create the upload session and staging paths on the destination site.', 'synchy'),
		],
		'uploading_archive' => [
			'label' => __('Upload Archive', 'synchy'),
			'description' => __('Transfer the main Backup & Restore zip archive to the destination.', 'synchy'),
		],
		'uploading_installer' => [
			'label' => __('Upload Installer', 'synchy'),
			'description' => __('Transfer installer.php so the destination can run the manual restore.', 'synchy'),
		],
		'finalizing_remote_package' => [
			'label' => __('Place Files in Root', 'synchy'),
			'description' => __('Finalize the upload and try to place the zip and installer in the destination WordPress root.', 'synchy'),
		],
		'complete' => [
			'label' => __('Ready to Restore', 'synchy'),
			'description' => __('The package is on the destination and ready for installer.php.', 'synchy'),
		],
	];
}

function synchy_get_site_sync_stage_order(): array
{
	return array_keys(synchy_get_site_sync_stage_definitions());
}

function synchy_mark_export_job_error(array $job, string $message): array
{
	if (($job['phase'] ?? '') !== 'error') {
		$job['last_phase'] = (string) ($job['phase'] ?? '');
	}

	$job['status'] = 'error';
	$job['phase'] = 'error';
	$job['message'] = $message;
	$job['progress'] = 100;

	if (!empty($job['temp_dir'])) {
		synchy_rrmdir((string) $job['temp_dir']);
	}

	synchy_set_notice('error', $message);

	return synchy_update_export_job($job);
}

function synchy_get_export_file_manifest(array $job): array
{
	$path = (string) ($job['file_manifest_path'] ?? '');

	if ($path === '' || !is_readable($path)) {
		return [];
	}

	$decoded = json_decode((string) file_get_contents($path), true);

	return is_array($decoded) ? $decoded : [];
}

function synchy_build_manifest(array $job): array
{
	global $wpdb;

	$archive_path = (string) $job['artifact_paths']['archive'];
	$skip_database = !empty($job['options']['skip_database']);

	return [
		'plugin' => 'Synchy',
		'plugin_version' => SYNCHY_VERSION,
		'package_id' => $job['package_id'],
		'package_name' => $job['package_name'],
		'package_mode' => 'full_export',
		'created_at_gmt' => gmdate('c'),
		'site' => [
			'home_url' => home_url('/'),
			'site_url' => site_url('/'),
			'wordpress_version' => get_bloginfo('version'),
			'php_version' => PHP_VERSION,
			'db_prefix' => $wpdb->prefix,
		],
		'output_directory' => $job['output_directory'],
		'filters' => [
			'active_groups' => array_values(
				array_keys(
					array_filter(
						$job['options'],
						static fn($value, $key): bool => str_starts_with((string) $key, 'exclude_') && !empty($value),
						ARRAY_FILTER_USE_BOTH
					)
				)
			),
			'custom_excludes' => preg_split('/\r\n|\r|\n/', (string) ($job['options']['custom_excludes'] ?? '')) ?: [],
		],
		'database' => [
			'path_in_archive' => $skip_database ? '' : 'synchy/database.sql',
			'tables' => (int) ($job['table_count'] ?? 0),
			'size_bytes' => (int) ($job['database_size'] ?? 0),
			'skipped' => $skip_database,
		],
		'files' => [
			'included_count' => (int) ($job['file_count'] ?? 0),
			'included_bytes' => (int) ($job['file_bytes'] ?? 0),
		],
		'artifacts' => [
			'archive' => [
				'filename' => $job['artifact_names']['archive'],
				'size_bytes' => (int) filesize($archive_path),
				'sha256' => hash_file('sha256', $archive_path),
			],
			'installer' => [
				'filename' => $job['artifact_names']['installer'],
			],
			'manifest' => [
				'filename' => $job['artifact_names']['manifest'],
			],
		],
	];
}

function synchy_escape_php_single_quoted_string(string $value): string
{
	return str_replace(
		["\\", "'"],
		["\\\\", "\\'"],
		$value
	);
}

function synchy_get_installer_template_path(): string
{
	return wp_normalize_path(plugin_dir_path(__FILE__) . 'assets/installer-template.php');
}

function synchy_generate_installer_contents(array $manifest, string $access_token = ''): string
{
	$template_path = synchy_get_installer_template_path();

	if (!is_readable($template_path)) {
		return '';
	}

	$template = (string) file_get_contents($template_path);
	$archive = isset($manifest['artifacts']['archive']) && is_array($manifest['artifacts']['archive']) ? $manifest['artifacts']['archive'] : [];
	$site = isset($manifest['site']) && is_array($manifest['site']) ? $manifest['site'] : [];
	$token_value = $access_token === '' ? '__SYNCHY_ACCESS_TOKEN__' : synchy_escape_php_single_quoted_string($access_token);

	return strtr(
		$template,
		[
			'__SYNCHY_ACCESS_TOKEN__' => $token_value,
			'__SYNCHY_PACKAGE_ID__' => synchy_escape_php_single_quoted_string((string) ($manifest['package_id'] ?? '')),
			'__SYNCHY_PACKAGE_NAME__' => synchy_escape_php_single_quoted_string((string) ($manifest['package_name'] ?? '')),
			'__SYNCHY_ARCHIVE_FILENAME__' => synchy_escape_php_single_quoted_string((string) ($archive['filename'] ?? 'site.zip')),
			'__SYNCHY_ARCHIVE_SIZE_BYTES__' => synchy_escape_php_single_quoted_string((string) ($archive['size_bytes'] ?? '0')),
			'__SYNCHY_ARCHIVE_SHA256__' => synchy_escape_php_single_quoted_string((string) ($archive['sha256'] ?? '')),
			'__SYNCHY_SOURCE_HOME_URL__' => synchy_escape_php_single_quoted_string((string) ($site['home_url'] ?? '')),
			'__SYNCHY_SOURCE_SITE_URL__' => synchy_escape_php_single_quoted_string((string) ($site['site_url'] ?? '')),
			'__SYNCHY_SOURCE_DB_PREFIX__' => synchy_escape_php_single_quoted_string((string) ($site['db_prefix'] ?? '')),
		]
	);
}

function synchy_start_export_job(array $raw_options, bool $force = false)
{
	$existing_job = synchy_get_running_export_job();

	if (!$force && $existing_job !== []) {
		return new WP_Error('synchy_export_running', __('A Synchy export is already running. Wait for it to finish before starting another one.', 'synchy'));
	}

	if (!class_exists('ZipArchive')) {
		return new WP_Error('synchy_missing_zip', __('ZipArchive is not available on this server.', 'synchy'));
	}

	$options = synchy_sanitize_export_options($raw_options);

	$package_name = synchy_get_stamped_package_name((string) $options['package_name']);
	$output_directory_abs = synchy_resolve_output_directory_path((string) $options['output_directory']);
	$output_directory_abs = wp_normalize_path(untrailingslashit($output_directory_abs));

	if (!wp_mkdir_p($output_directory_abs)) {
		return new WP_Error('synchy_output_dir_failed', __('Synchy could not create the export destination folder.', 'synchy'));
	}

	$package_id = 'synchy-' . gmdate('Ymd-His') . '-' . strtolower(wp_generate_password(6, false, false));
	$temp_dir = trailingslashit($output_directory_abs) . '.synchy-' . $package_id;
	$file_manifest_path = trailingslashit($temp_dir) . 'files.json';
	$database_path = trailingslashit($temp_dir) . 'database.sql';

	if (file_exists($temp_dir)) {
		synchy_rrmdir($temp_dir);
	}

	if (!wp_mkdir_p($temp_dir)) {
		return new WP_Error('synchy_temp_failed', __('Synchy could not create the temporary export workspace.', 'synchy'));
	}

	$artifact_paths = [
		'archive' => trailingslashit($output_directory_abs) . $package_name . '.zip',
		'installer' => trailingslashit($output_directory_abs) . $package_name . '-installer.php',
		'manifest' => trailingslashit($output_directory_abs) . $package_name . '-manifest.json',
	];
	$artifact_names = [
		'archive' => basename($artifact_paths['archive']),
		'installer' => basename($artifact_paths['installer']),
		'manifest' => basename($artifact_paths['manifest']),
	];

	foreach ($artifact_paths as $path) {
		if (file_exists($path)) {
			@unlink($path);
		}
	}

	$job = [
		'job_id' => wp_generate_uuid4(),
		'package_id' => $package_id,
		'package_name' => $package_name,
		'status' => 'running',
		'phase' => 'queued',
		'message' => __('Preparing export job.', 'synchy'),
		'progress' => 1,
		'created_at' => gmdate('c'),
		'output_directory' => synchy_display_output_directory($output_directory_abs),
		'output_directory_path' => $output_directory_abs,
		'options' => $options,
		'artifact_paths' => $artifact_paths,
		'artifact_names' => $artifact_names,
		'temp_dir' => $temp_dir,
		'file_manifest_path' => $file_manifest_path,
		'database_path' => $database_path,
		'file_count' => 0,
		'file_bytes' => 0,
		'cursor' => 0,
		'table_count' => 0,
		'database_size' => 0,
	];

	return synchy_update_export_job($job);
}

function synchy_process_export_job(array $job): array
{
	if (($job['status'] ?? '') !== 'running') {
		return $job;
	}

	if (function_exists('ignore_user_abort')) {
		ignore_user_abort(true);
	}

	if (function_exists('set_time_limit')) {
		@set_time_limit(0);
	}

	switch ($job['phase']) {
		case 'queued':
			$job['phase'] = !empty($job['options']['skip_database']) ? 'scanning_files' : 'dumping_database';
			$job['message'] = !empty($job['options']['skip_database'])
				? __('Scanning files to include in the code-only export.', 'synchy')
				: __('Exporting the database dump.', 'synchy');
			$job['progress'] = !empty($job['options']['skip_database']) ? 22 : 8;
			return synchy_update_export_job($job);

		case 'dumping_database':
			$database_dump = synchy_write_database_dump((string) $job['database_path'], !empty($job['options']['exclude_api_keys']));

			if (is_wp_error($database_dump)) {
				return synchy_mark_export_job_error($job, $database_dump->get_error_message());
			}

			$job['table_count'] = (int) $database_dump['tables'];
			$job['database_size'] = (int) $database_dump['size'];
			$job['phase'] = 'scanning_files';
			$job['message'] = __('Scanning files to include in the export.', 'synchy');
			$job['progress'] = 22;

			return synchy_update_export_job($job);

		case 'scanning_files':
			$exclude_patterns = synchy_get_effective_exclude_patterns(
				$job['options'],
				(string) $job['output_directory_path']
			);
			$file_collection = synchy_collect_export_files($exclude_patterns);

			if (is_wp_error($file_collection)) {
				return synchy_mark_export_job_error($job, $file_collection->get_error_message());
			}

			$json = wp_json_encode($file_collection['files'], JSON_UNESCAPED_SLASHES);

			if ($json === false || file_put_contents((string) $job['file_manifest_path'], $json) === false) {
				return synchy_mark_export_job_error($job, __('Synchy could not write the temporary file index for this export.', 'synchy'));
			}

			$job['file_count'] = (int) $file_collection['count'];
			$job['file_bytes'] = (int) $file_collection['bytes'];
			$job['cursor'] = 0;
			$job['phase'] = 'zipping_files';
			$job['message'] = __('Building the archive package.', 'synchy');
			$job['progress'] = 34;

			return synchy_update_export_job($job);

		case 'zipping_files':
			return synchy_process_export_zip_phase($job);

		case 'finalizing':
			return synchy_finalize_export_job($job);

		default:
			return synchy_mark_export_job_error($job, __('Synchy encountered an unknown export phase.', 'synchy'));
	}
}

function synchy_build_export_package(array $raw_options)
{
	$job = synchy_start_export_job($raw_options, true);

	if (is_wp_error($job)) {
		return $job;
	}

	do {
		$job = synchy_process_export_job($job);
	} while (($job['status'] ?? '') === 'running');

	if (($job['status'] ?? '') !== 'complete') {
		return new WP_Error('synchy_export_failed', (string) ($job['message'] ?? __('Synchy export failed.', 'synchy')));
	}

	return synchy_get_last_export();
}

function synchy_get_site_sync_package_directory(): string
{
	return trailingslashit(synchy_get_default_output_directory() . 'site-sync');
}

function synchy_get_site_sync_upload_chunk_bytes(): int
{
	$bytes = (int) apply_filters('synchy_site_sync_upload_chunk_bytes', 1 * MB_IN_BYTES);

	return max(512 * KB_IN_BYTES, $bytes);
}

function synchy_get_site_sync_export_options(array $site_sync_options): array
{
	$export_options = synchy_get_export_options();
	$destination_host = (string) wp_parse_url((string) ($site_sync_options['destination_url'] ?? ''), PHP_URL_HOST);
	$destination_slug = sanitize_title($destination_host !== '' ? $destination_host : 'destination');

	$export_options['output_directory'] = synchy_get_site_sync_package_directory();
	$export_options['package_name'] = 'synchy-site-sync-' . $destination_slug . '-' . gmdate('Ymd-His');
	$export_options['skip_database'] = 1;

	return $export_options;
}

function synchy_validate_site_sync_options(array $options)
{
	if ((string) ($options['destination_url'] ?? '') === '') {
		return new WP_Error('synchy_site_sync_missing_url', __('Enter the destination WordPress URL before continuing.', 'synchy'));
	}

	if ((string) ($options['destination_username'] ?? '') === '') {
		return new WP_Error('synchy_site_sync_missing_username', __('Enter the destination username before continuing.', 'synchy'));
	}

	if ((string) ($options['destination_application_password'] ?? '') === '') {
		return new WP_Error('synchy_site_sync_missing_password', __('Enter the destination application password before continuing.', 'synchy'));
	}

	$current_home = untrailingslashit(home_url('/'));
	$destination_home = untrailingslashit((string) $options['destination_url']);

	if ($current_home !== '' && $destination_home !== '' && $current_home === $destination_home) {
		return new WP_Error('synchy_site_sync_same_site', __('The destination URL matches this site. Choose a different WordPress site.', 'synchy'));
	}

	return true;
}

function synchy_get_site_sync_route_url(array $options, string $route): string
{
	return trailingslashit((string) $options['destination_url']) . 'wp-json/synchy/v1/' . ltrim($route, '/');
}

function synchy_site_sync_remote_request(array $options, string $route, string $method = 'GET', array $request_args = [])
{
	$validation = synchy_validate_site_sync_options($options);

	if (is_wp_error($validation)) {
		return $validation;
	}

	$url = synchy_get_site_sync_route_url($options, $route);
	$headers = isset($request_args['headers']) && is_array($request_args['headers']) ? $request_args['headers'] : [];
	$headers['Authorization'] = 'Basic ' . base64_encode(
		(string) $options['destination_username'] . ':' . (string) $options['destination_application_password']
	);
	$headers['Accept'] = 'application/json';

	$args = [
		'method' => strtoupper($method),
		'timeout' => (int) ($request_args['timeout'] ?? 30),
		'sslverify' => !empty($options['verify_ssl']),
		'headers' => $headers,
	];

	if (array_key_exists('body', $request_args)) {
		$args['body'] = $request_args['body'];
	}

	if (isset($request_args['data_format'])) {
		$args['data_format'] = $request_args['data_format'];
	}

	$response = wp_remote_request($url, $args);

	if (is_wp_error($response)) {
		return new WP_Error(
			'synchy_site_sync_remote_request_failed',
			sprintf(
				/* translators: 1: remote URL, 2: error message */
				__('Synchy could not reach %1$s. %2$s', 'synchy'),
				$url,
				$response->get_error_message()
			)
		);
	}

	$code = (int) wp_remote_retrieve_response_code($response);
	$body = (string) wp_remote_retrieve_body($response);
	$decoded = json_decode($body, true);
	$data = is_array($decoded) && array_key_exists('data', $decoded) ? $decoded['data'] : $decoded;

	if ($code < 200 || $code >= 300) {
		$message = is_array($data) && !empty($data['message'])
			? (string) $data['message']
			: sprintf(
				/* translators: %d: HTTP status code */
				__('Destination site returned HTTP %d.', 'synchy'),
				$code
			);

		return new WP_Error('synchy_site_sync_remote_http_error', $message, ['status' => $code, 'body' => $data]);
	}

	if (is_array($decoded) && array_key_exists('success', $decoded) && !$decoded['success']) {
		$message = is_array($data) && !empty($data['message']) ? (string) $data['message'] : __('The destination site rejected the Synchy request.', 'synchy');

		return new WP_Error('synchy_site_sync_remote_error', $message, ['body' => $data]);
	}

	if (!is_array($data)) {
		return ['rawBody' => $body];
	}

	return $data;
}

function synchy_test_site_sync_connection(array $options)
{
	$response = synchy_site_sync_remote_request($options, 'push/ping', 'GET', ['timeout' => 20]);

	if (is_wp_error($response)) {
		return $response;
	}

	if (empty($response['siteUrl']) || empty($response['pluginVersion'])) {
		return new WP_Error('synchy_site_sync_invalid_ping', __('The destination site responded, but it did not look like a Backup & Restore receiver.', 'synchy'));
	}

	synchy_maybe_adopt_remote_site_sync_version($response);

	return $response;
}

/**
 * Best-effort: tells the destination "you're the Live/Production side of this connection." The
 * destination is free to refuse (synchy_site_role_locked, if a human already set its role there
 * directly) -- that refusal is expected and meaningful, not a failure to swallow.
 */
function synchy_try_set_remote_site_role(array $options, string $role)
{
	return synchy_site_sync_remote_request(
		$options,
		'site-role',
		'POST',
		[
			'timeout' => 20,
			'body' => ['role' => $role],
		]
	);
}

/**
 * Paths inside the plugin folder that a release never ships. Mirrors the rsync
 * excludes in bin/build-release.sh, so a remote plugin update built from an
 * installed (possibly development) copy carries exactly what the release zip
 * would: no tests/ fixtures (which contain malware-shaped strings), no *.md
 * release notes, no nested dist/ builds.
 */
function synchy_is_self_update_excluded_path(string $relative_path): bool
{
	$relative_path = ltrim(wp_normalize_path($relative_path), '/');

	if ($relative_path === '') {
		return true;
	}

	$segments = explode('/', $relative_path);

	foreach ($segments as $segment) {
		if (in_array($segment, ['.git', '.github', '.DS_Store', 'dist', 'backups', 'releases', 'tests', 'node_modules'], true)) {
			return true;
		}
	}

	$basename = strtolower((string) end($segments));

	return str_ends_with($basename, '.md') || str_ends_with($basename, '.zip');
}

function synchy_build_self_update_package()
{
	if (!class_exists('ZipArchive')) {
		return new WP_Error('synchy_missing_zip', __('ZipArchive is not available on this server.', 'synchy'));
	}

	$temp_dir = synchy_prepare_sync_temp_dir('plugin-self-update');

	if (is_wp_error($temp_dir)) {
		return $temp_dir;
	}

	$plugin_dir = wp_normalize_path(defined('FREESIEM_SENTINEL_PLUGIN_DIR') ? FREESIEM_SENTINEL_PLUGIN_DIR : plugin_dir_path(__FILE__));
	$plugin_folder = defined('FREESIEM_SENTINEL_SLUG') ? FREESIEM_SENTINEL_SLUG : basename(untrailingslashit($plugin_dir));
	$plugin_folder = sanitize_file_name($plugin_folder !== '' ? $plugin_folder : 'synchy');
	$zip_filename = $plugin_folder === 'freesiem-sentinel' ? 'freesiem-sentinel.zip' : 'synchy.zip';
	$zip_path = wp_normalize_path(trailingslashit($temp_dir) . $zip_filename);
	$zip = new ZipArchive();
	$result = $zip->open($zip_path, ZipArchive::CREATE | ZipArchive::OVERWRITE);

	if ($result !== true) {
		synchy_rrmdir($temp_dir);
		return new WP_Error('synchy_self_update_zip_open_failed', __('Synchy could not create the remote plugin update package.', 'synchy'));
	}

	$iterator = new RecursiveIteratorIterator(
		new RecursiveDirectoryIterator($plugin_dir, FilesystemIterator::SKIP_DOTS),
		RecursiveIteratorIterator::SELF_FIRST
	);

	foreach ($iterator as $item) {
		if (!$item instanceof SplFileInfo || !$item->isFile()) {
			continue;
		}

		$absolute_path = wp_normalize_path($item->getPathname());
		$relative_path = ltrim(str_replace($plugin_dir, '', $absolute_path), '/');

		if (synchy_is_self_update_excluded_path($relative_path)) {
			continue;
		}

		if (!$zip->addFile($absolute_path, $plugin_folder . '/' . $relative_path)) {
			$zip->close();
			synchy_rrmdir($temp_dir);
			return new WP_Error(
				'synchy_self_update_zip_add_failed',
				sprintf(
					/* translators: %s: plugin file path */
					__('Synchy could not add %s to the remote plugin update package.', 'synchy'),
					$relative_path
				)
			);
		}
	}

	$closed = $zip->close();

	if (!$closed || !is_readable($zip_path) || filesize($zip_path) <= 0) {
		synchy_rrmdir($temp_dir);
		return new WP_Error('synchy_self_update_zip_write_failed', __('Synchy could not finish the remote plugin update package.', 'synchy'));
	}

	return [
		'zip_path' => $zip_path,
		'temp_dir' => $temp_dir,
		'filename' => $zip_filename,
	];
}

function synchy_get_self_update_plugin_file_entries(): array|WP_Error
{
	$plugin_dir = wp_normalize_path(defined('FREESIEM_SENTINEL_PLUGIN_DIR') ? FREESIEM_SENTINEL_PLUGIN_DIR : plugin_dir_path(__FILE__));
	$plugin_folder = defined('FREESIEM_SENTINEL_SLUG') ? FREESIEM_SENTINEL_SLUG : basename(untrailingslashit($plugin_dir));
	$plugin_folder = sanitize_file_name($plugin_folder !== '' ? $plugin_folder : 'synchy');

	if (!is_dir($plugin_dir)) {
		return new WP_Error('synchy_self_update_source_missing', __('Synchy could not find the local plugin files to package.', 'synchy'));
	}

	$files = [];
	$total_bytes = 0;
	$iterator = new RecursiveIteratorIterator(
		new RecursiveDirectoryIterator($plugin_dir, FilesystemIterator::SKIP_DOTS),
		RecursiveIteratorIterator::SELF_FIRST
	);

	foreach ($iterator as $item) {
		if (!$item instanceof SplFileInfo || !$item->isFile()) {
			continue;
		}

		$absolute_path = wp_normalize_path($item->getPathname());
		$relative_path = ltrim(str_replace($plugin_dir, '', $absolute_path), '/');

		if (synchy_is_self_update_excluded_path($relative_path)) {
			continue;
		}

		$size = (int) @filesize($absolute_path);
		$total_bytes += max(0, $size);
		$files[] = [
			'absolute_path' => $absolute_path,
			'archive_path' => 'plugins/' . $plugin_folder . '/' . $relative_path,
			'size' => $size,
			'scope_id' => 'files_plugins',
		];
	}

	return [
		'plugin_folder' => $plugin_folder,
		'files' => $files,
		'total_bytes' => $total_bytes,
	];
}

function synchy_update_remote_synchy_via_sync_package(array $options)
{
	$file_entries = synchy_get_self_update_plugin_file_entries();

	if (is_wp_error($file_entries)) {
		return $file_entries;
	}

	$temp_dir = synchy_prepare_sync_temp_dir('plugin-self-update-sync');

	if (is_wp_error($temp_dir)) {
		return $temp_dir;
	}

	try {
		$files = array_values((array) ($file_entries['files'] ?? []));
		$sync_time = time();
		$file_delta = [
			'mode' => 'baseline',
			'files' => $files,
			'count' => count($files),
			'bytes' => (int) ($file_entries['total_bytes'] ?? 0),
			'baseline_scopes' => ['files_plugins'],
			'selected_scopes' => ['files_plugins'],
		];
		$db_delta = [
			'mode' => 'baseline',
			'tables' => [],
			'table_counts' => [],
			'total_rows' => 0,
			'current_fingerprints' => [],
			'baseline_scopes' => [],
			'selected_scopes' => [],
		];
		$written = synchy_write_sync_package_from_parts($file_delta, $db_delta, $sync_time, $options, $temp_dir);

		if (is_wp_error($written)) {
			return $written;
		}

		$response = synchy_sync_remote_request(
			$options,
			$sync_time,
			(string) ($written['zip_path'] ?? ''),
			[
				'X-Syncy-Batch-Id' => 'sentinel-plugin-self-update',
				'X-Syncy-Batch-Label' => rawurlencode(__('Sentinel plugin self-update', 'synchy')),
				'X-Syncy-Batch-Type' => 'files',
				'X-Syncy-Batch-Sequence' => '1',
			]
		);

		if (is_wp_error($response)) {
			return $response;
		}

		return [
			'success' => true,
			'message' => __('Sentinel updated the destination plugin files through the Sync receiver.', 'synchy'),
			'pluginVersion' => synchy_get_display_version(),
			'fallback' => 'sync_package',
		];
	} finally {
		if (is_dir($temp_dir)) {
			synchy_rrmdir($temp_dir);
		}
	}
}

function synchy_remove_self_update_excluded_files(string $source_dir): void
{
	$source_dir = untrailingslashit(wp_normalize_path($source_dir));

	if (!is_dir($source_dir)) {
		return;
	}

	$iterator = new RecursiveIteratorIterator(
		new RecursiveDirectoryIterator($source_dir, FilesystemIterator::SKIP_DOTS),
		RecursiveIteratorIterator::CHILD_FIRST
	);

	foreach ($iterator as $item) {
		$path = wp_normalize_path($item->getPathname());
		$relative_path = ltrim(substr($path, strlen($source_dir)), '/');

		if (!synchy_is_self_update_excluded_path($relative_path)) {
			continue;
		}

		if ($item->isDir() && !$item->isLink()) {
			@rmdir($path);
		} else {
			@unlink($path);
		}
	}
}

/**
 * Delete files in the installed plugin folder that the just-applied update
 * package does not contain, then remove directories left empty.
 *
 * Guarded so a malformed package can never empty the plugin: the destination
 * must be a direct child of the plugins directory, and the package must carry
 * the plugin's main file.
 */
function synchy_prune_self_update_stale_files(string $source_dir, string $destination_dir): int
{
	$source_dir = untrailingslashit(wp_normalize_path($source_dir));
	$destination_dir = untrailingslashit(wp_normalize_path($destination_dir));
	$plugins_dir = untrailingslashit(wp_normalize_path(WP_PLUGIN_DIR));

	if (!is_dir($source_dir) || !is_dir($destination_dir) || dirname($destination_dir) !== $plugins_dir) {
		return 0;
	}

	$main_file = basename($destination_dir) === 'freesiem-sentinel' ? 'freesiem-sentinel.php' : basename($destination_dir) . '.php';

	if (!is_file($source_dir . '/' . $main_file)) {
		return 0;
	}

	$deleted = 0;
	$iterator = new RecursiveIteratorIterator(
		new RecursiveDirectoryIterator($destination_dir, FilesystemIterator::SKIP_DOTS),
		RecursiveIteratorIterator::CHILD_FIRST
	);

	foreach ($iterator as $item) {
		$path = wp_normalize_path($item->getPathname());
		$relative_path = ltrim(substr($path, strlen($destination_dir)), '/');

		if ($relative_path === '') {
			continue;
		}

		if ($item->isDir() && !$item->isLink()) {
			// CHILD_FIRST: its contents were already handled; rmdir only succeeds when empty.
			if (!is_dir($source_dir . '/' . $relative_path)) {
				@rmdir($path);
			}

			continue;
		}

		if (!file_exists($source_dir . '/' . $relative_path) && @unlink($path)) {
			$deleted++;
		}
	}

	return $deleted;
}

function synchy_copy_directory_contents(string $source_dir, string $destination_dir)
{
	$source_dir = wp_normalize_path($source_dir);
	$destination_dir = wp_normalize_path($destination_dir);

	if (!is_dir($source_dir)) {
		return new WP_Error('synchy_copy_source_missing', __('Synchy could not find the extracted plugin files to install.', 'synchy'));
	}

	if (!wp_mkdir_p($destination_dir)) {
		return new WP_Error('synchy_copy_destination_missing', __('Synchy could not prepare the destination plugin folder.', 'synchy'));
	}

	$iterator = new RecursiveIteratorIterator(
		new RecursiveDirectoryIterator($source_dir, FilesystemIterator::SKIP_DOTS),
		RecursiveIteratorIterator::SELF_FIRST
	);

	foreach ($iterator as $item) {
		if (!$item instanceof SplFileInfo) {
			continue;
		}

		$source_path = wp_normalize_path($item->getPathname());
		$relative_path = ltrim(str_replace($source_dir, '', $source_path), '/');
		$destination_path = wp_normalize_path(trailingslashit($destination_dir) . $relative_path);

		if ($item->isDir()) {
			if (!wp_mkdir_p($destination_path)) {
				return new WP_Error(
					'synchy_copy_destination_dir_failed',
					sprintf(
						/* translators: %s: directory path */
						__('Synchy could not prepare the plugin folder %s on the destination site.', 'synchy'),
						$relative_path
					)
				);
			}

			continue;
		}

		if (!wp_mkdir_p(dirname($destination_path))) {
			return new WP_Error('synchy_copy_destination_parent_failed', __('Synchy could not prepare the destination plugin parent folder.', 'synchy'));
		}

		if (@copy($source_path, $destination_path) === false) {
			return new WP_Error(
				'synchy_copy_destination_file_failed',
				sprintf(
					/* translators: %s: file path */
					__('Synchy could not install the Synchy file %s on the destination site.', 'synchy'),
					$relative_path
				)
			);
		}
	}

	return true;
}

/**
 * Called on the destination right after this plugin's own PHP files change on disk. Several
 * independent layers can keep serving the pre-change bytecode/response even though the file is
 * already correct, and each needs its own explicit invalidation -- there's no single call that
 * covers all of them, and none of them reliably self-heal on a short timer on typical hosting
 * (opcache is commonly configured with validate_timestamps off precisely so it never re-checks
 * disk on its own; LiteSpeed's own cache is unrelated to opcache and needs its own purge).
 */
function synchy_bust_destination_code_caches(): void
{
	if (function_exists('opcache_reset')) {
		opcache_reset();
	}

	wp_cache_flush();

	if (has_action('litespeed_purge_all')) {
		do_action('litespeed_purge_all');
	}

	if (class_exists('\LiteSpeed\Purge') && method_exists('\LiteSpeed\Purge', 'purge_all')) {
		\LiteSpeed\Purge::purge_all();
	}
}

function synchy_apply_self_update_package(string $zip_path)
{
	if (!class_exists('ZipArchive')) {
		return new WP_Error('synchy_self_update_unzip_missing', __('ZipArchive is not available on the destination site.', 'synchy'));
	}

	$temp_dir = synchy_prepare_sync_temp_dir('plugin-self-update-receive');

	if (is_wp_error($temp_dir)) {
		return $temp_dir;
	}

	try {
		$zip = new ZipArchive();
		$opened = $zip->open($zip_path);

		if ($opened !== true) {
			return new WP_Error('synchy_self_update_zip_open_failed', __('Synchy could not open the destination plugin update package.', 'synchy'));
		}

		for ($index = 0; $index < $zip->numFiles; $index++) {
			$name = wp_normalize_path((string) $zip->getNameIndex($index));

			if ($name === '' || str_starts_with($name, '/') || str_contains($name, '../') || str_contains($name, '..\\')) {
				$zip->close();
				return new WP_Error('synchy_self_update_zip_invalid_path', __('The destination plugin update package contains an invalid file path.', 'synchy'));
			}
		}

		$extracted = $zip->extractTo($temp_dir);
		$zip->close();

		if (!$extracted) {
			return new WP_Error('synchy_self_update_extract_failed', __('Synchy could not extract the destination plugin update package.', 'synchy'));
		}

		$sentinel_source_dir = wp_normalize_path(trailingslashit($temp_dir) . 'freesiem-sentinel');
		$synchy_source_dir = wp_normalize_path(trailingslashit($temp_dir) . 'synchy');
		$source_dir = is_dir($sentinel_source_dir) ? $sentinel_source_dir : $synchy_source_dir;
		$destination_dir = is_dir($sentinel_source_dir) && defined('FREESIEM_SENTINEL_PLUGIN_DIR')
			? wp_normalize_path(FREESIEM_SENTINEL_PLUGIN_DIR)
			: wp_normalize_path(plugin_dir_path(__FILE__));
		// A sender still on an older version packages tests/ and *.md too; drop
		// them here so the receiver never installs them, whoever sent the update.
		synchy_remove_self_update_excluded_files($source_dir);

		$copied = synchy_copy_directory_contents($source_dir, $destination_dir);

		if (is_wp_error($copied)) {
			return $copied;
		}

		// Copying over the old folder never removed anything, so files dropped
		// from the plugin (and dev files a past update brought in) stayed forever.
		// Make the destination an exact mirror of the package.
		synchy_prune_self_update_stale_files($source_dir, $destination_dir);

		// The files on disk are now the new version, but PHP's opcode cache (and, on this host,
		// LiteSpeed's own cache) can keep serving the pre-update response to every request after
		// this one -- including the very next connection check -- until something invalidates it.
		synchy_bust_destination_code_caches();

		$self_update_user = wp_get_current_user();
		synchy_record_sync_receive_history_entry([
			'sourceUrl' => '',
			'updatedBy' => $self_update_user instanceof WP_User ? (string) $self_update_user->user_login : '',
			'mode' => 'self_update',
			'filesSynced' => 0,
			'dbRowsSynced' => 0,
			'deletedFiles' => 0,
			'deletedPosts' => 0,
		]);

		return [
			// synchy_get_display_version() still reflects this request's already-loaded copy of
			// the old file -- PHP constants can't be redefined mid-request even after an opcache
			// reset -- so this response's pluginVersion is expected to lag by one request. The
			// next request (e.g. the connection re-check right after this call) is what actually
			// confirms the new version.
			'pluginVersion' => synchy_get_display_version(),
			'pluginDirectory' => $destination_dir,
		];
	} finally {
		if (is_dir($temp_dir)) {
			synchy_rrmdir($temp_dir);
		}
	}
}

function synchy_update_remote_synchy(array $options)
{
	$package = synchy_build_self_update_package();

	if (is_wp_error($package)) {
		return $package;
	}

	try {
		$body = file_get_contents((string) $package['zip_path']);

		if ($body === false || $body === '') {
			return new WP_Error('synchy_self_update_package_read_failed', __('Synchy could not read the remote plugin update package before upload.', 'synchy'));
		}

		$response = synchy_site_sync_remote_request(
			$options,
			'plugin/update-self',
			'POST',
			[
				'timeout' => 120,
				'headers' => [
					'Content-Type' => 'application/zip',
					'X-Synchy-Filename' => (string) ($package['filename'] ?? 'synchy.zip'),
				],
				'body' => $body,
				'data_format' => 'body',
			]
		);

		if (is_wp_error($response)) {
			$status = (int) $response->get_error_data('status');

			if ($status >= 500 || $status === 0) {
				return synchy_update_remote_synchy_via_sync_package($options);
			}

			return $response;
		}

		return $response;
	} finally {
		if (!empty($package['temp_dir']) && is_dir((string) $package['temp_dir'])) {
			synchy_rrmdir((string) $package['temp_dir']);
		}
	}
}

function synchy_get_remote_sync_status(array $options)
{
	$response = synchy_site_sync_remote_request($options, 'push/status', 'GET', ['timeout' => 20]);

	if (is_wp_error($response)) {
		return $response;
	}

	if (!is_array($response)) {
		return new WP_Error('synchy_site_sync_invalid_status', __('The destination site returned an invalid Sync status payload.', 'synchy'));
	}

	return $response;
}

function synchy_validate_sync_version_compatibility(array $options)
{
	$remote_status = synchy_get_remote_sync_status($options);

	if (is_wp_error($remote_status)) {
		return $remote_status;
	}

	$local_version = synchy_get_site_sync_version();
	$remote_version = [];

	if (!empty($remote_status['siteVersion']) && is_array($remote_status['siteVersion'])) {
		$remote_version = synchy_normalize_site_sync_version($remote_status['siteVersion']);
	} elseif (!empty($remote_status['status']['siteVersion']) && is_array($remote_status['status']['siteVersion'])) {
		$remote_version = synchy_normalize_site_sync_version($remote_status['status']['siteVersion']);
	}

	if ($remote_version === []) {
		return true;
	}

	$local_is_set = synchy_site_sync_version_is_set($local_version);
	$remote_is_set = synchy_site_sync_version_is_set($remote_version);
	$local_site_id = (string) ($local_version['siteId'] ?? '');
	$remote_site_id = (string) ($remote_version['siteId'] ?? '');

	if ($local_is_set && $remote_is_set && $local_site_id !== '' && $remote_site_id !== '' && $local_site_id !== $remote_site_id) {
		return new WP_Error(
			'synchy_sync_version_lineage_mismatch',
			__('The destination site has a different Sync version lineage. Run a baseline/full Sync only after confirming this is the correct destination.', 'synchy')
		);
	}

	if (synchy_compare_site_sync_versions($remote_version, $local_version) > 0) {
		return new WP_Error(
			'synchy_sync_destination_newer',
			sprintf(
				/* translators: 1: destination version number, 2: local version number */
				__('The destination site is newer than local Sync state (live v%1$s, local v%2$s). Reverse sync live changes back to DDEV before pushing, or override the local site version below if the live version is actually stale.', 'synchy'),
				synchy_site_sync_version_string($remote_version),
				synchy_site_sync_version_string($local_version)
			)
		);
	}

	return true;
}

function synchy_get_sync_remote_route_url(array $options): string
{
	return trailingslashit((string) $options['destination_url']) . 'wp-json/syncy/v1/sync';
}

function synchy_get_sync_remote_response_error_message(int $code, string $body, $data): string
{
	if (is_array($data) && !empty($data['message'])) {
		return (string) $data['message'];
	}

	$text = function_exists('wp_strip_all_tags') ? wp_strip_all_tags($body) : strip_tags($body);
	$text = html_entity_decode($text, ENT_QUOTES | ENT_HTML5, 'UTF-8');
	$text = trim((string) preg_replace('/\s+/', ' ', $text));

	if ($text !== '' && str_contains($text, 'There has been a critical error on this website')) {
		return __('Destination site hit a WordPress critical error while applying Sync. Check the destination PHP error log for the fatal error.', 'synchy');
	}

	if ($text !== '') {
		$excerpt = substr($text, 0, 240);

		if ($code >= 200 && $code < 300) {
			return sprintf(
				/* translators: %s: cleaned response excerpt */
				__('Destination site returned a non-JSON response during Sync: %s', 'synchy'),
				$excerpt
			);
		}

		return sprintf(
			/* translators: 1: HTTP status code, 2: cleaned response excerpt */
			__('Destination site returned HTTP %1$d during Sync: %2$s', 'synchy'),
			$code,
			$excerpt
		);
	}

	if ($code >= 200 && $code < 300) {
		return __('Destination site returned an unreadable response during Sync.', 'synchy');
	}

	return sprintf(__('Destination site returned HTTP %d during Sync.', 'synchy'), $code);
}

function synchy_sync_remote_request(array $options, int $expected_sync_time, string $zip_path, array $extra_headers = [])
{
	$validation = synchy_validate_site_sync_options($options);

	if (is_wp_error($validation)) {
		return $validation;
	}

	if (!is_readable($zip_path)) {
		return new WP_Error('synchy_sync_package_missing', __('Synchy could not read the generated sync package before upload.', 'synchy'));
	}

	$body = file_get_contents($zip_path);

	if ($body === false || $body === '') {
		return new WP_Error('synchy_sync_package_read_failed', __('Synchy could not read the sync package data before upload.', 'synchy'));
	}

	$response = wp_remote_post(
		synchy_get_sync_remote_route_url($options),
		[
			'timeout' => 600,
			'sslverify' => !empty($options['verify_ssl']),
			'headers' => array_merge([
				'Authorization' => 'Basic ' . base64_encode(
					(string) $options['destination_username'] . ':' . (string) $options['destination_application_password']
				),
				'Content-Type' => 'application/zip',
				'Accept' => 'application/json',
				'X-Syncy-Filename' => basename($zip_path),
			], $extra_headers),
			'body' => $body,
			'data_format' => 'body',
		]
	);

	if (is_wp_error($response)) {
		if ($expected_sync_time > 0) {
			$recovered = synchy_wait_for_remote_sync_completion($options, $expected_sync_time, 180);

			if (!is_wp_error($recovered)) {
				return $recovered;
			}
		}

		return new WP_Error(
			'synchy_sync_remote_request_failed',
			sprintf(
				/* translators: 1: remote URL, 2: error message */
				__('Synchy could not reach %1$s. %2$s', 'synchy'),
				synchy_get_sync_remote_route_url($options),
				$response->get_error_message()
			)
		);
	}

	$code = (int) wp_remote_retrieve_response_code($response);
	$body = (string) wp_remote_retrieve_body($response);
	$data = json_decode($body, true);

	if ($code < 200 || $code >= 300 || !is_array($data)) {
		if (in_array($code, [502, 503, 504], true) && $expected_sync_time > 0) {
			$recovered = synchy_wait_for_remote_sync_completion($options, $expected_sync_time, 150);

			if (!is_wp_error($recovered)) {
				return $recovered;
			}
		}

		$message = synchy_get_sync_remote_response_error_message($code, $body, $data);

		return new WP_Error('synchy_sync_remote_http_error', $message);
	}

	if (!empty($data['success']) || !array_key_exists('success', $data)) {
		return isset($data['data']) && is_array($data['data']) ? $data['data'] : $data;
	}

	$message = isset($data['message']) ? (string) $data['message'] : __('The destination site rejected the Sync request.', 'synchy');

	return new WP_Error('synchy_sync_remote_rejected', $message);
}

function synchy_wait_for_remote_sync_completion(array $options, int $expected_sync_time, int $timeout_seconds = 150)
{
	$deadline = time() + max(15, $timeout_seconds);
	$last_error = null;

	while (time() <= $deadline) {
		$status = synchy_get_remote_sync_status($options);

		if (!is_wp_error($status)) {
			$remote_status = isset($status['status']) && is_array($status['status']) ? $status['status'] : [];
			$last_sync_time = max(0, (int) ($remote_status['lastSyncTime'] ?? 0));
			$state = (string) ($remote_status['status'] ?? '');

			if ($state === 'success' && $last_sync_time >= $expected_sync_time) {
				return [
					'success' => true,
					'mode' => (string) ($remote_status['mode'] ?? 'delta'),
					'filesSynced' => (int) ($remote_status['filesSynced'] ?? 0),
					'dbRowsSynced' => (int) ($remote_status['dbRowsSynced'] ?? 0),
					'lastSyncTime' => $last_sync_time,
					'message' => (string) ($remote_status['message'] ?? __('Destination site finished Sync after its HTTP response timed out.', 'synchy')),
					'recoveredAfterHttpError' => true,
				];
			}

			if ($state === 'error' && $last_sync_time >= $expected_sync_time) {
				return new WP_Error(
					'synchy_sync_remote_rejected',
					(string) ($remote_status['message'] ?? __('The destination site reported a Sync error after its HTTP response timed out.', 'synchy'))
				);
			}
		} else {
			$last_error = $status;
		}

		sleep(5);
	}

	return $last_error instanceof WP_Error
		? $last_error
		: new WP_Error('synchy_sync_remote_status_timeout', __('The destination site did not confirm whether the timed-out Sync finished successfully.', 'synchy'));
}

function synchy_build_sync_batch_request_headers(array $job, array $batch): array
{
	return [
		'X-Syncy-Sync-Id' => (string) ($job['sync_id'] ?? ''),
		'X-Syncy-Batch-Id' => (string) ($batch['batch_id'] ?? ''),
		'X-Syncy-Batch-Label' => rawurlencode((string) ($batch['label'] ?? '')),
		'X-Syncy-Batch-Type' => (string) ($batch['type'] ?? ''),
		'X-Syncy-Batch-Sequence' => (string) ((int) ($batch['sequence'] ?? 0)),
		'X-Syncy-Scope-Part-Index' => (string) ((int) ($batch['scope_part_index'] ?? 0)),
		'X-Syncy-Scope-Part-Total' => (string) ((int) ($batch['scope_part_total'] ?? 0)),
	];
}

function synchy_build_sync_batch_package(array $options, array $job, array $batch)
{
	$batch_payload = synchy_read_full_sync_batch_payload($batch);
	$next_state = synchy_read_full_sync_next_state($job);
	$site_version = isset($next_state['site_version']) && is_array($next_state['site_version'])
		? synchy_normalize_site_sync_version($next_state['site_version'])
		: [];
	$temp_dir = synchy_prepare_sync_temp_dir('full-batch');

	if (is_wp_error($temp_dir)) {
		return $temp_dir;
	}

	$file_delta = [
		'mode' => 'baseline',
		'files' => array_values((array) ($batch_payload['files'] ?? [])),
		'count' => (int) ($batch['file_count'] ?? 0),
		'bytes' => array_sum(array_map(static fn(array $file): int => (int) ($file['size'] ?? 0), (array) ($batch_payload['files'] ?? []))),
		'baseline_scopes' => [(string) ($batch['scope_id'] ?? '')],
		'selected_scopes' => [(string) ($batch['scope_id'] ?? '')],
		'sync_id' => (string) ($job['sync_id'] ?? ''),
		'site_version' => $site_version,
	];
	$db_tables = (array) ($batch_payload['tables'] ?? []);
	$db_total_rows = 0;

	foreach ($db_tables as $table_data) {
		$db_total_rows += count((array) ($table_data['rows'] ?? []));
	}

	$db_delta = [
		'mode' => 'baseline',
		'tables' => $db_tables,
		'table_counts' => array_map(static fn(array $table): int => count((array) ($table['rows'] ?? [])), $db_tables),
		'total_rows' => $db_total_rows,
		'current_fingerprints' => [],
		'baseline_scopes' => [(string) ($batch['scope_id'] ?? '')],
		'selected_scopes' => [(string) ($batch['scope_id'] ?? '')],
		'site_version' => $site_version,
	];
	$sync_time = min(time(), max(0, (int) ($job['sync_time_base'] ?? time())) + max(1, (int) ($batch['sequence'] ?? 1)));
	$written = synchy_write_sync_package_from_parts($file_delta, $db_delta, $sync_time, $options, $temp_dir);

	if (is_wp_error($written)) {
		synchy_rrmdir($temp_dir);
		return $written;
	}

	return [
		'temp_dir' => $temp_dir,
		'zip_path' => (string) ($written['zip_path'] ?? ''),
		'sync_time' => $sync_time,
	];
}

function synchy_calculate_full_sync_job_progress(array $job): int
{
	$total = max(1, (int) ($job['total_work_units'] ?? 0));
	$completed = max(0, (int) ($job['completed_work_units'] ?? 0));

	return min(99, (int) floor(($completed / $total) * 100));
}

function synchy_mark_full_sync_batch_complete(array $job, int $index): array
{
	$batch = (array) ($job['batches'][$index] ?? []);
	$job['batches'][$index]['status'] = 'complete';
	$job['batches'][$index]['completed_at'] = gmdate('c');
	$job['batches'][$index]['error_message'] = '';
	$job['completed_batches'] = (int) ($job['completed_batches'] ?? 0) + 1;
	$job['completed_work_units'] = (int) ($job['completed_work_units'] ?? 0) + (int) ($batch['work_units'] ?? 0);
	$job['progress'] = synchy_calculate_full_sync_job_progress($job);

	return $job;
}

function synchy_mark_full_sync_batch_failed(array $job, int $index, string $message): array
{
	$job['batches'][$index]['status'] = 'failed';
	$job['batches'][$index]['error_message'] = $message;
	$job['batches'][$index]['failed_at'] = gmdate('c');
	$job['status'] = 'failed_partial';
	$job['phase'] = 'error';
	$job['resumable'] = true;
	$job['pause_requested'] = false;
	$job['message'] = $message;
	synchy_set_sync_status([
		'status' => 'error',
		'mode' => 'baseline',
		'filesSynced' => (int) ($job['files_count'] ?? 0),
		'dbRowsSynced' => (int) ($job['db_rows'] ?? 0),
		'durationSeconds' => 0,
		'destinationUrl' => (string) ($job['destination_url'] ?? ''),
		'selectedScopeLabels' => (array) ($job['selected_scope_labels'] ?? []),
		'at' => gmdate('c'),
		'message' => $message,
		'lastSyncTime' => synchy_get_sync_last_time(),
	]);

	return synchy_update_sync_job($job);
}

function synchy_finalize_full_sync_success(array $job, array $options, float $started_at): array
{
	$next_state = synchy_read_full_sync_next_state($job);
	$next_state['last_result'] = [
		'mode' => 'baseline',
		'filesSynced' => (int) ($job['files_count'] ?? 0),
		'dbRowsSynced' => (int) ($job['db_rows'] ?? 0),
		'at' => gmdate('c'),
	];

	$state_written = synchy_write_sync_state($next_state);
	$sync_time = max(0, (int) ($next_state['last_sync_time'] ?? time()));
	$site_version = isset($next_state['site_version']) && is_array($next_state['site_version'])
		? synchy_normalize_site_sync_version($next_state['site_version'])
		: synchy_get_site_sync_version();
	synchy_set_sync_last_time($sync_time);
	$duration = round(microtime(true) - $started_at, 2);
	$job['status'] = 'complete';
	$job['phase'] = 'complete';
	$job['progress'] = 100;
	$job['resumable'] = false;
	$job['pause_requested'] = false;
	$job['current_batch_label'] = '';
	$job['message'] = sprintf(
		__('Full Sync finished: %1$d files, %2$d DB rows, %3$d batches in %4$s.', 'synchy'),
		(int) ($job['files_count'] ?? 0),
		(int) ($job['db_rows'] ?? 0),
		(int) ($job['total_batches'] ?? 0),
		synchy_format_sync_duration($duration)
	);

	if (!empty($job['mirror_note'])) {
		$job['message'] .= ' ' . (string) $job['mirror_note'];
	}

	synchy_update_sync_job($job);

	$status = [
		'status' => 'success',
		'mode' => 'baseline',
		'filesSynced' => (int) ($job['files_count'] ?? 0),
		'dbRowsSynced' => (int) ($job['db_rows'] ?? 0),
		'durationSeconds' => $duration,
		'destinationUrl' => (string) ($options['destination_url'] ?? ''),
		'selectedScopeLabels' => (array) ($job['selected_scope_labels'] ?? []),
		'at' => gmdate('c'),
		'lastSyncTime' => $sync_time,
		'siteVersion' => $site_version,
		'message' => $job['message'],
	];

	if (is_wp_error($state_written)) {
		$status['message'] .= ' ' . __('The live site finished, but Synchy could not update the local sync state file.', 'synchy');
	}

	synchy_set_sync_status($status);
	synchy_apply_site_sync_version($site_version);

	if (!empty($job['temp_dir']) && is_dir((string) $job['temp_dir'])) {
		synchy_rrmdir((string) $job['temp_dir']);
	}

	return $status;
}

function synchy_process_full_sync_job(array $job, array $options)
{
	$batches = array_values(array_filter((array) ($job['batches'] ?? []), 'is_array'));
	$started_at = (float) ($job['started_at_unix'] ?? microtime(true));

	if (($job['status'] ?? '') !== 'running') {
		return $job;
	}

	foreach ($batches as $index => $batch) {
		$state = (string) ($job['batches'][$index]['status'] ?? 'pending');

		if ($state === 'complete') {
			continue;
		}

		if ($state === 'running') {
			$job['batches'][$index]['status'] = 'pending';
			$job['batches'][$index]['error_message'] = '';
		}

		$job['status'] = 'running';
		$job['phase'] = 'sending_package';
		$job['current_batch_index'] = $index + 1;
		$job['current_batch_label'] = (string) ($batch['label'] ?? '');
		$job['message'] = sprintf(
			__('Syncing batch %1$d of %2$d: %3$s', 'synchy'),
			$index + 1,
			count($batches),
			(string) ($batch['label'] ?? '')
		);
		$job['batches'][$index]['status'] = 'running';
		synchy_update_sync_job($job);

		$package = synchy_build_sync_batch_package($options, $job, $batch);

		if (is_wp_error($package)) {
			return synchy_mark_full_sync_batch_failed($job, $index, $package->get_error_message());
		}

		$remote = synchy_sync_remote_request(
			$options,
			(int) ($package['sync_time'] ?? 0),
			(string) ($package['zip_path'] ?? ''),
			synchy_build_sync_batch_request_headers($job, $batch)
		);

		if (!empty($package['temp_dir']) && is_dir((string) $package['temp_dir'])) {
			synchy_rrmdir((string) $package['temp_dir']);
		}

		if (is_wp_error($remote)) {
			return synchy_mark_full_sync_batch_failed($job, $index, $remote->get_error_message());
		}

		$job = synchy_mark_full_sync_batch_complete($job, $index);
		$job['message'] = sprintf(
			/* translators: 1: completed batch number, 2: total batch count, 3: batch label */
			__('Finished batch %1$d of %2$d: %3$s', 'synchy'),
			$index + 1,
			count($batches),
			(string) ($batch['label'] ?? '')
		);
		synchy_update_sync_job($job);

		if (!empty($job['pause_requested']) && ($index + 1) < count($batches)) {
			$job['status'] = 'paused';
			$job['phase'] = 'complete';
			$job['message'] = __('Full Sync paused after the current batch. Resume to continue the remaining items.', 'synchy');
			$job['resumable'] = true;
			$job['current_batch_label'] = '';
			synchy_update_sync_job($job);
			synchy_set_sync_status([
				'status' => 'paused',
				'mode' => 'baseline',
				'filesSynced' => (int) ($job['files_count'] ?? 0),
				'dbRowsSynced' => (int) ($job['db_rows'] ?? 0),
				'durationSeconds' => round(microtime(true) - $started_at, 2),
				'destinationUrl' => (string) ($options['destination_url'] ?? ''),
				'selectedScopeLabels' => (array) ($job['selected_scope_labels'] ?? []),
				'at' => gmdate('c'),
				'message' => $job['message'],
				'lastSyncTime' => synchy_get_sync_last_time(),
			]);
			return $job;
		}

		return $job;
	}

	if (in_array('db_content', (array) ($job['selected_scope_ids'] ?? []), true)) {
		$job['phase'] = 'sending_package';
		$job['message'] = __('Reconciling destination post meta with this site.', 'synchy');
		synchy_update_sync_job($job);
		$mirrored = synchy_send_full_sync_postmeta_mirror($options, in_array('db_taxonomies', (array) ($job['selected_scope_ids'] ?? []), true));

		if (is_array($mirrored)) {
			$job['mirror_report'] = $mirrored;
			$job['mirror_note'] = sprintf(
				$mirrored['applied']
					? 'Removed from the destination: %1$d posts/pages/styles, %2$d meta rows, %3$d term links, %4$d orphan terms.'
					: 'Found on the destination but NOT removed (report only): %1$d posts/pages/styles, %2$d meta rows, %3$d term links, %4$d orphan terms.',
				(int) $mirrored['postsTotal'],
				(int) $mirrored['metaRows'],
				(int) $mirrored['termLinks'],
				(int) $mirrored['orphanTerms']
			);
			$job = synchy_update_sync_job($job);
		}

		if (is_wp_error($mirrored)) {
			$job['status'] = 'failed_partial';
			$job['phase'] = 'error';
			$job['resumable'] = true;
			$job['message'] = $mirrored->get_error_message();

			return synchy_update_sync_job($job);
		}
	}

	return synchy_finalize_full_sync_success($job, $options, $started_at);
}

function synchy_pause_full_sync_job(): array|WP_Error
{
	$job = synchy_get_sync_job();

	if (($job['run_mode'] ?? '') !== 'full' || ($job['status'] ?? '') !== 'running') {
		return new WP_Error('synchy_full_sync_not_running', __('There is no running full Sync to pause right now.', 'synchy'));
	}

	$job['pause_requested'] = true;
	$job['message'] = __('Pause requested. Synchy will stop after the current batch finishes.', 'synchy');

	return synchy_update_sync_job($job);
}

function synchy_resume_full_sync_job(array $options)
{
	$job = synchy_get_sync_job();

	if (($job['run_mode'] ?? '') !== 'full' || !synchy_is_resumable_sync_job_status((string) ($job['status'] ?? ''))) {
		return new WP_Error('synchy_full_sync_not_resumable', __('There is no paused or partial full Sync available to resume.', 'synchy'));
	}

	if ((string) ($job['options_signature'] ?? '') !== synchy_build_sync_options_signature($options)) {
		return new WP_Error('synchy_full_sync_resume_mismatch', __('The saved full Sync no longer matches the current destination or scope settings. Run a fresh Full Sync preview first.', 'synchy'));
	}

	if (empty($job['temp_dir']) || !is_dir((string) $job['temp_dir'])) {
		return new WP_Error('synchy_full_sync_resume_missing', __('Synchy could not find the saved full Sync plan on disk. Run a fresh Full Sync preview first.', 'synchy'));
	}

	$job['status'] = 'running';
	$job['phase'] = 'sending_package';
	$job['pause_requested'] = false;
	$job['message'] = __('Resuming the remaining full Sync batches.', 'synchy');
	$job = synchy_update_sync_job($job);
	$job = synchy_schedule_full_sync_worker($job, 0);
	synchy_trigger_full_sync_worker_async((string) ($job['worker_token'] ?? ''));

	return $job;
}

function synchy_continue_full_sync_job(array $options)
{
	$job = synchy_get_sync_job();

	if (($job['run_mode'] ?? '') !== 'full') {
		return new WP_Error('synchy_full_sync_not_found', __('There is no full Sync job available to continue.', 'synchy'));
	}

	if (($job['status'] ?? '') !== 'running') {
		return $job;
	}

	if ((string) ($job['options_signature'] ?? '') !== synchy_build_sync_options_signature($options)) {
		return new WP_Error('synchy_full_sync_continue_mismatch', __('The saved full Sync no longer matches the current destination or scope settings. Run a fresh Full Sync preview first.', 'synchy'));
	}

	$worker_token = (string) ($job['worker_token'] ?? '');

	if ($worker_token === '') {
		return new WP_Error('synchy_full_sync_worker_missing', __('Synchy could not find the requested full Sync worker.', 'synchy'));
	}

	return synchy_run_full_sync_worker_by_token($worker_token);
}

function synchy_run_full_sync_worker_by_token(string $worker_token, string $profile_id = '')
{
	$worker_token = sanitize_text_field($worker_token);

	if ($profile_id !== '') {
		synchy_set_site_sync_profile_context($profile_id);
	}

	$job = synchy_get_sync_job();

	if ($worker_token === '' || ($job['run_mode'] ?? '') !== 'full' || (string) ($job['worker_token'] ?? '') !== $worker_token) {
		return new WP_Error('synchy_full_sync_worker_missing', __('Synchy could not find the requested full Sync worker.', 'synchy'));
	}

	if (($job['status'] ?? '') !== 'running') {
		return $job;
	}

	$lock_token = wp_generate_password(20, false, false);
	$locked_job = synchy_acquire_full_sync_job_lock($job, $lock_token);

	if (is_wp_error($locked_job)) {
		if ($locked_job->get_error_code() === 'synchy_full_sync_locked') {
			return $job;
		}

		return $locked_job;
	}

	$job = $locked_job;

	try {
		$options = synchy_get_site_sync_options();
		$result = synchy_process_full_sync_job($job, $options);

		if (is_wp_error($result)) {
			return $result;
		}

		$job = is_array($result) ? $result : synchy_get_sync_job();
		$job = synchy_release_full_sync_job_lock($job, $lock_token);

		if (($job['run_mode'] ?? '') === 'full' && ($job['status'] ?? '') === 'running') {
			$job = synchy_schedule_full_sync_worker($job, 1);
			synchy_trigger_full_sync_worker_async((string) ($job['worker_token'] ?? ''), (string) ($job['profile_id'] ?? ''));
		}

		return $job;
	} finally {
		$latest_job = synchy_get_sync_job();

		if (($latest_job['run_mode'] ?? '') === 'full' && (string) ($latest_job['worker_lock_token'] ?? '') === $lock_token) {
			synchy_release_full_sync_job_lock($latest_job, $lock_token);
		}
	}
}

function synchy_sync_is_local_url_host(string $host): bool
{
	$host = strtolower(trim($host, "[] \t\n\r\0\x0B."));

	if ($host === '' || $host === 'localhost' || $host === '127.0.0.1' || $host === '::1') {
		return $host !== '';
	}

	foreach (['.ddev.site', '.lndo.site', '.test', '.local', '.localhost'] as $suffix) {
		if (str_ends_with($host, $suffix)) {
			return true;
		}
	}

	return false;
}

function synchy_sync_replace_local_url_origins(string $value, string $replace, bool &$changed): string
{
	$replace = untrailingslashit(trim($replace));

	if ($value === '' || $replace === '') {
		return $value;
	}

	$replace_escaped = str_replace('/', '\\/', $replace);
	$patterns = [
		'#https?:\\\\/\\\\/([^\\\\/\\s"\'<>]+)#i' => $replace_escaped,
		'#https?://([^/\\s"\'<>]+)#i' => $replace,
	];
	$updated = $value;

	foreach ($patterns as $pattern => $replacement) {
		$updated = (string) preg_replace_callback(
			$pattern,
			static function (array $matches) use ($replacement, &$changed): string {
				$host = preg_replace('/:\\d+$/', '', (string) ($matches[1] ?? '')) ?: '';

				if (!synchy_sync_is_local_url_host($host)) {
					return (string) $matches[0];
				}

				$changed = true;

				return $replacement;
			},
			$updated
		);
	}

	return $updated;
}

function synchy_sync_apply_replacements($value, array $replacements, bool &$changed, string $local_url_replace = '')
{
	if (is_string($value)) {
		if (function_exists('is_serialized') && is_serialized($value)) {
			$decoded = maybe_unserialize($value);
			$updated = synchy_sync_apply_replacements($decoded, $replacements, $changed, $local_url_replace);

			return maybe_serialize($updated);
		}

		$updated = $value;

		foreach ($replacements as $search => $replace) {
			$updated = str_replace($search, $replace, $updated);
		}

		$updated = synchy_sync_replace_local_url_origins($updated, $local_url_replace, $changed);

		if ($updated !== $value) {
			$changed = true;
		}

		return $updated;
	}

	if (is_array($value)) {
		foreach ($value as $key => $item) {
			$value[$key] = synchy_sync_apply_replacements($item, $replacements, $changed, $local_url_replace);
		}

		return $value;
	}

	if (is_object($value)) {
		foreach (get_object_vars($value) as $key => $item) {
			$value->$key = synchy_sync_apply_replacements($item, $replacements, $changed, $local_url_replace);
		}

		return $value;
	}

	return $value;
}

function synchy_get_sync_replacements(array $manifest): array
{
	$source = isset($manifest['source']) && is_array($manifest['source']) ? $manifest['source'] : [];
	$target_home = untrailingslashit(home_url('/'));
	$target_home_trailing = trailingslashit($target_home);
	$target_site = untrailingslashit(site_url('/'));
	$target_site_trailing = trailingslashit($target_site);
	$target_abs = wp_normalize_path(ABSPATH);
	$target_content = wp_normalize_path(WP_CONTENT_DIR);
	$replacements = [];

	$append_pairs = static function (array &$pairs, string $search, string $replace, ?string $replace_trailing = null): void {
		$search = trim($search);
		$replace = trim($replace);

		if ($search === '' || $replace === '') {
			return;
		}

		$replace_trailing = $replace_trailing ?? trailingslashit($replace);
		$pairs[] = [$search, str_ends_with($search, '/') ? $replace_trailing : $replace];

		$trimmed_search = untrailingslashit($search);

		if ($trimmed_search !== '') {
			$pairs[] = [$trimmed_search, $replace];
			$pairs[] = [trailingslashit($trimmed_search), $replace_trailing];
		}
	};

	$pairs = [];
	$append_pairs($pairs, (string) ($source['siteUrl'] ?? ''), $target_site, $target_site_trailing);
	$append_pairs($pairs, (string) ($source['homeUrl'] ?? ''), $target_home, $target_home_trailing);
	$append_pairs($pairs, (string) ($source['contentPath'] ?? ''), $target_content, trailingslashit($target_content));
	$append_pairs($pairs, (string) ($source['absPath'] ?? ''), $target_abs, trailingslashit($target_abs));
	$append_pairs($pairs, $target_site . 'wp-content/', $target_site_trailing . 'wp-content/', $target_site_trailing . 'wp-content/');
	$append_pairs($pairs, $target_home . 'wp-content/', $target_home_trailing . 'wp-content/', $target_home_trailing . 'wp-content/');

	foreach ((array) ($source['siteUrlAliases'] ?? []) as $alias) {
		$alias = trim((string) $alias);

		if ($alias === '') {
			continue;
		}

		$append_pairs($pairs, $alias, $target_site, $target_site_trailing);
	}

	foreach ((array) ($source['homeUrlAliases'] ?? []) as $alias) {
		$alias = trim((string) $alias);

		if ($alias === '') {
			continue;
		}

		$append_pairs($pairs, $alias, $target_home, $target_home_trailing);
	}

	foreach ($pairs as $pair) {
		$search = (string) $pair[0];
		$replace = (string) $pair[1];

		if ($search === '' || $replace === '' || $search === $replace) {
			continue;
		}

		$replacements[$search] = $replace;
		$trimmed_search = untrailingslashit($search);
		$trimmed_replace = untrailingslashit($replace);

		if ($trimmed_search !== '' && $trimmed_search !== $search && !isset($replacements[$trimmed_search])) {
			$replacements[$trimmed_search] = $trimmed_replace;
		}
	}

	uksort(
		$replacements,
		static fn(string $left, string $right): int => strlen($right) <=> strlen($left)
	);

	return $replacements;
}

function synchy_build_sync_sql_from_manifest(array $manifest, string $sql_path)
{
	global $wpdb;

	$database = isset($manifest['database']) && is_array($manifest['database']) ? $manifest['database'] : [];
	$tables = isset($database['tables']) && is_array($database['tables']) ? $database['tables'] : [];
	$replacements = synchy_get_sync_replacements($manifest);
	$local_url_replace = untrailingslashit(home_url('/'));
	$prepared_tables = [];
	$prepared_option_rows = [];

	foreach ($tables as $table => $data) {
		if (!is_array($data)) {
			continue;
		}

		if (synchy_is_ajcore_protected_table((string) $table)) {
			continue;
		}

		$rows = isset($data['rows']) && is_array($data['rows']) ? $data['rows'] : [];
		$prepared_rows = [];

		foreach ($rows as $row) {
			if (!is_array($row)) {
				continue;
			}

			$changed = false;
			$prepared_rows[] = synchy_sync_apply_replacements($row, $replacements, $changed, $local_url_replace);
		}

		if ($table === $wpdb->options) {
			$prepared_option_rows = array_values(array_filter($prepared_rows, static fn(array $row): bool => synchy_should_sync_option_row($row)));
			continue;
		}

		if ($table === $wpdb->posts && $prepared_rows !== []) {
			$existing_authors = [];

			foreach (synchy_fetch_rows_by_ids($wpdb->posts, 'ID', array_map(static fn(array $row): int => (int) ($row['ID'] ?? 0), $prepared_rows), ['ID', 'post_author']) as $existing) {
				$existing_authors[(int) $existing['ID']] = (int) $existing['post_author'];
			}

			$prepared_rows = synchy_remap_post_authors(
				$prepared_rows,
				(array) ($manifest['authors'] ?? []),
				$existing_authors,
				static function (string $login, string $email): int {
					$user = $login !== '' ? get_user_by('login', $login) : false;
					$user = $user ?: ($email !== '' ? get_user_by('email', $email) : false);

					return $user ? (int) $user->ID : 0;
				}
			);
		}

		$prepared_tables[$table] = [
			'rows' => $prepared_rows,
			'key_columns' => array_values((array) ($data['keyColumns'] ?? [])),
			'update_columns' => array_values((array) ($data['updateColumns'] ?? [])),
		];
	}

	$result = synchy_write_sync_sql_file($prepared_tables, $sql_path);

	if (is_wp_error($result)) {
		return $result;
	}

	$expected_statements = 0;

	foreach ($prepared_tables as $prepared_table_name => $prepared_table) {
		$expected_statements += count(synchy_build_sync_table_statements((string) $prepared_table_name, (array) $prepared_table));
	}

	return [
		'expectedStatements' => $expected_statements,
		'tables' => $prepared_tables,
		'optionRows' => $prepared_option_rows,
		'totalRows' => array_sum(array_map(static fn(array $table): int => count((array) ($table['rows'] ?? [])), $prepared_tables)) + count($prepared_option_rows),
	];
}

function synchy_normalize_sync_option_autoload($autoload)
{
	if (is_bool($autoload)) {
		return $autoload ? 'yes' : 'no';
	}

	$autoload = strtolower(trim((string) $autoload));

	if ($autoload === '') {
		return null;
	}

	$truthy = ['yes', 'on', 'true', '1', 'auto', 'auto-on', 'auto-yes'];
	$falsy = ['no', 'off', 'false', '0', 'auto-off', 'auto-no'];

	if (in_array($autoload, $truthy, true)) {
		return 'yes';
	}

	if (in_array($autoload, $falsy, true)) {
		return 'no';
	}

	return null;
}

/**
 * Post authors: posts carry the SOURCE site's user ID, but users are never synced and IDs differ per
 * site, so a copied post pointed at nobody -- or at somebody else (a customer). The package now
 * carries [source user ID => login/email]; the destination maps each author to its own user with the
 * same login (then email). With no match, an existing post keeps the author it already has on this
 * site, and a new post gets 0. Pure; $resolve(login, email) returns a destination user ID or 0.
 */
function synchy_remap_post_authors(array $rows, array $authors, array $existing_authors, callable $resolve): array
{
	foreach ($rows as $index => $row) {
		if (!is_array($row) || !array_key_exists('post_author', $row)) {
			continue;
		}

		$source_id = (int) $row['post_author'];
		$known = $authors[$source_id] ?? null;
		$mapped = is_array($known) ? (int) $resolve((string) ($known['login'] ?? ''), (string) ($known['email'] ?? '')) : 0;
		$post_id = (int) ($row['ID'] ?? 0);
		$rows[$index]['post_author'] = $mapped > 0 ? $mapped : (int) ($existing_authors[$post_id] ?? 0);
	}

	return $rows;
}

function synchy_apply_sync_option_rows(array $rows)
{
	global $wpdb;

	if ($rows === []) {
		return 0;
	}

	$applied = 0;

	foreach ($rows as $row) {
		if (!is_array($row)) {
			continue;
		}

		$option_name = isset($row['option_name']) ? (string) $row['option_name'] : '';

		if ($option_name === '') {
			continue;
		}

		if (!synchy_should_sync_option_row($row)) {
			continue;
		}

		$option_value = array_key_exists('option_value', $row) ? maybe_unserialize($row['option_value']) : null;

		// active_plugins is pushed as a whole-array snapshot of the source's active plugins, but
		// applying it verbatim would deactivate anything active on the destination only (plugin
		// state drift, destination-specific plugins) and only activate what the source happens to
		// have active right now. Sync should never flip an existing destination plugin's state --
		// it should only turn on plugins that are newly active on the source, so this unions the
		// two lists instead of overwriting.
		if ($option_name === 'active_plugins' && is_array($option_value)) {
			$incoming_active = array_values(array_unique(array_filter($option_value, 'is_string')));
			$destination_active = get_option('active_plugins', []);
			$destination_active = is_array($destination_active) ? array_values(array_unique(array_filter($destination_active, 'is_string'))) : [];
			$option_value = array_values(array_unique(array_merge($destination_active, $incoming_active)));
		}

		$autoload = synchy_normalize_sync_option_autoload($row['autoload'] ?? null);
		$exists = get_option($option_name, null);

		if ($exists === null) {
			if ($autoload === null) {
				add_option($option_name, $option_value);
			} else {
				add_option($option_name, $option_value, '', $autoload === 'yes');
			}
		} elseif ($autoload === null) {
			update_option($option_name, $option_value);
		} else {
			update_option($option_name, $option_value, $autoload === 'yes');
		}

		if ($autoload !== null) {
			$wpdb->update(
				$wpdb->options,
				['autoload' => $autoload],
				['option_name' => $option_name],
				['%s'],
				['%s']
			);
		}

		wp_cache_delete($option_name, 'options');
		$applied++;
	}

	wp_cache_delete('alloptions', 'options');
	wp_load_alloptions(true);

	return $applied;
}

function synchy_iterate_sync_sql_statements(string $sql_path, callable $callback): int
{
	$handle = @fopen($sql_path, 'rb');

	if ($handle === false) {
		throw new RuntimeException('Could not open the Sync SQL file.');
	}

	$buffer = '';
	$in_single_quote = false;
	$in_double_quote = false;
	$escaped = false;
	$statement_count = 0;

	while (($line = fgets($handle)) !== false) {
		// trim(), not === '': the newline after a statement's ';' is appended to the buffer, so a
		// strict empty check let the next table's "-- Table:" header glue onto its INSERT and the
		// whole statement was then discarded as a comment (every table after the first was lost).
		if (!$in_single_quote && !$in_double_quote && trim($buffer) === '') {
			$buffer = '';
			$trimmed = ltrim($line);

			if ($trimmed === '' || strncmp($trimmed, '-- ', 3) === 0) {
				continue;
			}
		}

		$length = strlen($line);

		for ($index = 0; $index < $length; $index++) {
			$character = $line[$index];
			$buffer .= $character;

			if ($escaped) {
				$escaped = false;
				continue;
			}

			if ($character === '\\') {
				$escaped = true;
				continue;
			}

			if ($character === "'" && !$in_double_quote) {
				$in_single_quote = !$in_single_quote;
				continue;
			}

			if ($character === '"' && !$in_single_quote) {
				$in_double_quote = !$in_double_quote;
				continue;
			}

			if ($character === ';' && !$in_single_quote && !$in_double_quote) {
				$statement = trim($buffer);
				$buffer = '';

				if ($statement === '' || strncmp(ltrim($statement), '-- ', 3) === 0) {
					continue;
				}

				$callback($statement);
				$statement_count++;
			}
		}
	}

	fclose($handle);
	$statement = trim($buffer);

	if ($statement !== '' && strncmp(ltrim($statement), '-- ', 3) !== 0) {
		$callback($statement);
		$statement_count++;
	}

	return $statement_count;
}

/**
 * "Merge, never replace" enforced where SQL actually runs. The only statements a Sync may execute
 * on a destination are: INSERT INTO <sync table> (...) VALUES ... [ON DUPLICATE KEY UPDATE ...], and
 * DELETE FROM <postmeta> for exact (post_id, meta_key) pairs. Anything else -- TRUNCATE, DROP,
 * REPLACE, UPDATE, INSERT ... SELECT, or a DELETE on any other table or without exact pairs -- is
 * refused, so a package can never replace wp_posts or wp_postmeta wholesale.
 */
function synchy_sync_statement_allowed(string $statement, array $allowed_tables, string $postmeta_table): bool
{
	$statement = trim($statement);

	if (preg_match('/^INSERT\s+INTO\s+`([^`]+)`\s*\(/i', $statement, $m)) {
		return in_array($m[1], $allowed_tables, true)
			&& stripos($statement, ') VALUES') !== false
			&& !preg_match('/\)\s*SELECT\s/i', $statement);
	}

	if (preg_match('/^DELETE\s+FROM\s+`([^`]+)`\s+WHERE\s+\(`post_id`\s*=\s*\d+\s+AND\s+`meta_key`\s*=\s*\'/i', $statement, $m)) {
		return $m[1] === $postmeta_table
			&& preg_match('/^DELETE\s+FROM\s+`[^`]+`\s+WHERE\s+\(`post_id`\s*=\s*\d+\s+AND\s+`meta_key`\s*=\s*\'.+\'\)(\s+OR\s+\(`post_id`\s*=\s*\d+\s+AND\s+`meta_key`\s*=\s*\'.+\'\))*;?$/is', $statement) === 1;
	}

	return false;
}

function synchy_execute_sync_sql_file(string $sql_path)
{
	global $wpdb;

	$wpdb->query('START TRANSACTION');

	try {
		$count = synchy_iterate_sync_sql_statements(
			$sql_path,
			static function (string $statement) use ($wpdb): void {
				if (preg_match('/^\s*INSERT\s+INTO\s+`?([^`\s(]+)`?/i', $statement, $matches) && synchy_is_ajcore_protected_table((string) $matches[1])) {
					throw new RuntimeException('Refusing to write protected AJ Core runtime table.');
				}

				if (!synchy_sync_statement_allowed($statement, array_keys(synchy_get_sync_table_specs()), $wpdb->postmeta)) {
					throw new RuntimeException('Refusing a statement that is not an INSERT into a sync table or an exact postmeta pair delete (merge, never replace).');
				}

				$result = $wpdb->query($statement);

				if ($result === false) {
					throw new RuntimeException((string) $wpdb->last_error);
				}
			}
		);

		$wpdb->query('COMMIT');

		return $count;
	} catch (Throwable $throwable) {
		$wpdb->query('ROLLBACK');

		return new WP_Error(
			'synchy_sync_sql_execute_failed',
			sprintf(
				/* translators: %s: SQL error */
				__('Synchy could not apply the Sync database delta. %s', 'synchy'),
				$throwable->getMessage()
			)
		);
	}
}

/**
 * Full Sync tail: for every post the source sends, drop destination postmeta keys the source no
 * longer has for it (e.g. a different record's leftover attachment meta). $post_keys is
 * [post_id => [meta_key, ...]]. Posts that don't exist here are skipped.
 */
function synchy_apply_sync_postmeta_mirror(array $post_keys, bool $apply = false): int
{
	global $wpdb;

	$deleted = 0;
	$table = '`' . str_replace('`', '``', $wpdb->postmeta) . '`';

	foreach ($post_keys as $post_id => $keys) {
		$post_id = (int) $post_id;

		// Attachments here are frequently live-created customer files, so their meta is never pruned.
		if ($post_id <= 0 || !is_array($keys) || get_post_type($post_id) === 'attachment') {
			continue;
		}

		// Report-only unless the source explicitly asked to remove extras: nothing on the live site is
		// deleted automatically. $deleted counts rows removed (apply) or rows that WOULD be removed.
		// Protected keys (live-owned markers) are always kept.
		$verb = $apply ? 'DELETE FROM ' : 'SELECT COUNT(*) FROM ';
		$keys = array_values(array_unique(array_merge(array_map('strval', $keys), synchy_get_protected_postmeta_keys())));
		$placeholders = implode(', ', array_fill(0, count($keys), '%s'));
		$sql = $wpdb->prepare(
			$verb . $table . ' WHERE `post_id` = %d AND `meta_key` NOT IN (' . $placeholders . ')',
			array_merge([$post_id], $keys)
		);

		$result = $apply ? $wpdb->query($sql) : (int) $wpdb->get_var($sql);
		$deleted += is_int($result) ? $result : 0;
	}

	return $deleted;
}

/**
 * Full Sync tail: this site's posts, pages and global-styles records must equal the source's.
 * $source_ids is ['post' => [ids], 'page' => [ids], 'wp_global_styles' => [ids]] -- every one the source has. Destination posts and
 * pages not in that list are force-deleted. Guards: an empty list is refused, the front page,
 * posts page and privacy page are kept, and a run that would remove more than half of what is
 * here (min 10) is refused so a bad payload can never wipe the site.
 */
function synchy_apply_sync_post_mirror(array $source_ids, bool $apply = false)
{
	global $wpdb;

	$keep_source = [];

	$mirrored_types = ['post', 'page', 'wp_global_styles'];

	foreach ($mirrored_types as $type) {
		$keep_source[$type] = array_flip(array_map('intval', (array) ($source_ids[$type] ?? [])));
	}

	if ($keep_source['post'] === [] && $keep_source['page'] === []) {
		return new WP_Error('synchy_post_mirror_empty', __('Post mirror refused: the source sent no posts or pages.', 'synchy'), ['status' => 400]);
	}

	$protected = array_filter([
		(int) get_option('page_on_front'),
		(int) get_option('page_for_posts'),
		(int) get_option('wp_page_for_privacy_policy'),
	]);

	$rows = $wpdb->get_results(
		"SELECT `ID`, `post_type`, `post_name` FROM `{$wpdb->posts}` WHERE `post_type` IN ('post','page','wp_global_styles') AND `post_status` <> 'auto-draft'",
		ARRAY_A
	);
	$extra = [];
	// The active theme's own global-styles record is never removed, even if the source lacks it.
	$active_styles_slug = 'wp-global-styles-' . urlencode(get_stylesheet());

	foreach ((array) $rows as $row) {
		$id = (int) $row['ID'];

		if ((string) $row['post_type'] === 'wp_global_styles' && (string) $row['post_name'] === $active_styles_slug) {
			continue;
		}

		if (!isset($keep_source[(string) $row['post_type']][$id]) && !in_array($id, $protected, true)) {
			$extra[] = $id;
		}
	}

	if (!$apply) {
		// Report only: nothing is deleted. Orphan terms are counted for the same reason.
		$report = [];

		foreach (array_slice($extra, 0, 200) as $id) {
			$report[] = ['id' => $id, 'type' => (string) get_post_type($id), 'title' => (string) get_the_title($id)];
		}

		$orphan_count = (int) $wpdb->get_var("SELECT COUNT(*) FROM `{$wpdb->terms}` t LEFT JOIN `{$wpdb->term_taxonomy}` tt ON tt.`term_id` = t.`term_id` WHERE tt.`term_id` IS NULL");

		return ['deleted' => 0, 'ids' => [], 'orphanTerms' => 0, 'wouldDelete' => $report, 'wouldDeleteTotal' => count($extra), 'wouldDeleteOrphanTerms' => $orphan_count];
	}

	if (count($extra) > max(10, (int) ceil(count((array) $rows) / 2))) {
		return new WP_Error(
			'synchy_post_mirror_too_many',
			sprintf(
				/* translators: 1: posts to remove, 2: posts/pages on this site */
				__('Post mirror refused: it would remove %1$d of %2$d posts and pages on this site.', 'synchy'),
				count($extra),
				count((array) $rows)
			),
			['status' => 409]
		);
	}

	if (!function_exists('wp_delete_post')) {
		require_once ABSPATH . 'wp-admin/includes/post.php';
	}

	$deleted = 0;
	$affected_terms = [];

	foreach ($extra as $id) {
		// wp_delete_post() only clears links for taxonomies registered to the post's type, so
		// links to any other taxonomy (e.g. a nav menu term) would be left pointing at nothing.
		foreach ((array) $wpdb->get_col($wpdb->prepare("SELECT `term_taxonomy_id` FROM `{$wpdb->term_relationships}` WHERE `object_id` = %d", $id)) as $term_taxonomy_id) {
			$affected_terms[(int) $term_taxonomy_id] = true;
		}

		if (wp_delete_post($id, true) !== false) {
			$deleted++;
			$wpdb->delete($wpdb->term_relationships, ['object_id' => $id], ['%d']);
		}
	}

	foreach (array_keys($affected_terms) as $term_taxonomy_id) {
		$taxonomy = (string) $wpdb->get_var($wpdb->prepare("SELECT `taxonomy` FROM `{$wpdb->term_taxonomy}` WHERE `term_taxonomy_id` = %d", $term_taxonomy_id));

		if ($taxonomy !== '') {
			wp_update_term_count_now([$term_taxonomy_id], $taxonomy);
		}
	}

	// Terms with no taxonomy row can't be referenced by anything; they are leftovers of earlier
	// overwrites. Remove them (and their term meta) so the destination's term list matches.
	$orphans = array_map('intval', (array) $wpdb->get_col(
		"SELECT t.`term_id` FROM `{$wpdb->terms}` t LEFT JOIN `{$wpdb->term_taxonomy}` tt ON tt.`term_id` = t.`term_id` WHERE tt.`term_id` IS NULL"
	));

	foreach ($orphans as $term_id) {
		$wpdb->delete($wpdb->termmeta, ['term_id' => $term_id], ['%d']);
		$wpdb->delete($wpdb->terms, ['term_id' => $term_id], ['%d']);
	}

	return ['deleted' => $deleted, 'ids' => $extra, 'orphanTerms' => count($orphans)];
}

/**
 * Full Sync tail, term links: for every post the source sends, drop destination term
 * relationships the source doesn't have for it. $map is [object_id => [term_taxonomy_id, ...]].
 * Without this a post (or nav menu item) kept stale links from earlier overwrites, e.g. a menu
 * item also related to an unrelated taxonomy term. Term counts are recalculated afterwards.
 */
function synchy_apply_sync_term_relationship_mirror(array $map, bool $apply = false): int
{
	global $wpdb;

	$deleted = 0;
	$affected = [];
	$table = '`' . str_replace('`', '``', $wpdb->term_relationships) . '`';

	foreach ($map as $object_id => $term_taxonomy_ids) {
		$object_id = (int) $object_id;

		if ($object_id <= 0 || !is_array($term_taxonomy_ids) || get_post($object_id) === null || get_post_type($object_id) === 'attachment') {
			continue;
		}

		$keep = array_values(array_unique(array_map('intval', $term_taxonomy_ids)));
		$sql = 'SELECT `term_taxonomy_id` FROM ' . $table . ' WHERE `object_id` = %d';
		$existing = array_map('intval', (array) $wpdb->get_col($wpdb->prepare($sql, $object_id)));

		foreach (array_diff($existing, $keep) as $term_taxonomy_id) {
			if ($apply) {
				$wpdb->delete($wpdb->term_relationships, ['object_id' => $object_id, 'term_taxonomy_id' => $term_taxonomy_id], ['%d', '%d']);
			}

			$affected[$term_taxonomy_id] = true;
			$deleted++;
		}
	}

	foreach ($apply ? array_keys($affected) : [] as $term_taxonomy_id) {
		$taxonomy = (string) $wpdb->get_var($wpdb->prepare("SELECT `taxonomy` FROM `{$wpdb->term_taxonomy}` WHERE `term_taxonomy_id` = %d", $term_taxonomy_id));

		if ($taxonomy !== '') {
			wp_update_term_count_now([(int) $term_taxonomy_id], $taxonomy);
		}
	}

	return $deleted;
}

/**
 * Source side of the Full Sync tail: sends every synced post's complete meta-key list so the
 * destination can prune stale meta. Chunked to keep each request small.
 */
/** Nothing on the destination is removed unless this is switched on: wp option update synchy_full_sync_remove_extras 1 */
function synchy_full_sync_removes_extras(): bool
{
	return (bool) get_option('synchy_full_sync_remove_extras', 0);
}

function synchy_send_full_sync_postmeta_mirror(array $options, bool $with_term_links = false)
{
	global $wpdb;

	$rows = $wpdb->get_results('SELECT `post_id`, `meta_key` FROM `' . str_replace('`', '``', $wpdb->postmeta) . '`', ARRAY_A);
	$customer = array_flip(synchy_get_customer_file_ids());
	$by_post = [];

	foreach ((array) $rows as $row) {
		if (!isset($customer[(int) $row['post_id']])) {
			$by_post[(int) $row['post_id']][] = (string) $row['meta_key'];
		}
	}

	foreach ($wpdb->get_col('SELECT `ID` FROM `' . str_replace('`', '``', $wpdb->posts) . '`') as $post_id) {
		if (!isset($customer[(int) $post_id])) {
			$by_post[(int) $post_id] = $by_post[(int) $post_id] ?? [];
		}
	}

	$source_ids = ['post' => [], 'page' => [], 'wp_global_styles' => []];

	foreach ((array) $wpdb->get_results("SELECT `ID`, `post_type` FROM `{$wpdb->posts}` WHERE `post_type` IN ('post','page','wp_global_styles') AND `post_status` <> 'auto-draft'", ARRAY_A) as $row) {
		$source_ids[(string) $row['post_type']][] = (int) $row['ID'];
	}

	$apply = synchy_full_sync_removes_extras();
	$report = ['applied' => $apply, 'posts' => [], 'postsTotal' => 0, 'metaRows' => 0, 'termLinks' => 0, 'orphanTerms' => 0];
	$result = synchy_site_sync_remote_request(
		$options,
		'sync/mirror',
		'POST',
		['timeout' => 60, 'body' => wp_json_encode(['source_post_ids' => $source_ids, 'apply' => $apply]), 'headers' => ['Content-Type' => 'application/json']]
	);

	if (is_wp_error($result)) {
		return $result;
	}

	$report['posts'] = (array) ($result['wouldDelete'] ?? []);
	$report['postsTotal'] = $apply ? (int) ($result['deletedPosts'] ?? $result['deleted'] ?? 0) : (int) ($result['wouldDeleteTotal'] ?? 0);
	$report['orphanTerms'] = $apply ? (int) ($result['orphanTerms'] ?? 0) : (int) ($result['wouldDeleteOrphanTerms'] ?? 0);

	$by_object = [];

	if ($with_term_links) {
		foreach ((array) $wpdb->get_results('SELECT `object_id`, `term_taxonomy_id` FROM `' . str_replace('`', '``', $wpdb->term_relationships) . '`', ARRAY_A) as $row) {
			$by_object[(int) $row['object_id']][] = (int) $row['term_taxonomy_id'];
		}
	}

	foreach (array_chunk($by_post, 400, true) as $chunk) {
		$payload = ['post_keys' => $chunk, 'apply' => $apply];

		if ($with_term_links) {
			$payload['term_links'] = array_intersect_key($by_object, $chunk) + array_fill_keys(array_keys($chunk), []);
			$payload['term_links'] = array_intersect_key($payload['term_links'], $chunk);
		}

		$result = synchy_site_sync_remote_request(
			$options,
			'sync/mirror',
			'POST',
			['timeout' => 60, 'body' => wp_json_encode($payload), 'headers' => ['Content-Type' => 'application/json']]
		);

		if (is_wp_error($result)) {
			return $result;
		}

		$report['metaRows'] += (int) ($result['metaRows'] ?? 0);
		$report['termLinks'] += (int) ($result['termLinks'] ?? 0);
	}

	return $report;
}

function synchy_get_manifest_table_rows_by_suffix(array $manifest, string $suffix): array
{
	$tables = isset($manifest['database']['tables']) && is_array($manifest['database']['tables']) ? $manifest['database']['tables'] : [];

	foreach ($tables as $table_name => $table_data) {
		if (str_ends_with((string) $table_name, $suffix) && is_array($table_data)) {
			return array_values((array) ($table_data['rows'] ?? []));
		}
	}

	return [];
}

function synchy_merge_nav_menu_repair_rows(array $existing, string $key_field, array $incoming): array
{
	foreach ($incoming as $row) {
		if (!is_array($row)) {
			continue;
		}

		$key = isset($row[$key_field]) ? (string) $row[$key_field] : '';

		if ($key === '') {
			$key = md5((string) wp_json_encode($row));
		}

		$existing[$key] = $row;
	}

	return $existing;
}

function synchy_get_nav_menu_repair_state_path(): string
{
	$upload_dir = wp_upload_dir(null, false);
	$base_dir = isset($upload_dir['basedir']) ? (string) $upload_dir['basedir'] : '';

	if ($base_dir === '') {
		$base_dir = WP_CONTENT_DIR . '/uploads';
	}

	return trailingslashit(wp_normalize_path($base_dir)) . 'synchy/nav-menu-repair-state.json';
}

function synchy_get_nav_menu_repair_state(): array
{
	$path = synchy_get_nav_menu_repair_state_path();

	if (is_readable($path)) {
		$decoded = json_decode((string) file_get_contents($path), true);

		if (is_array($decoded)) {
			return $decoded;
		}
	}

	$state = get_option('synchy_nav_menu_repair_state', []);

	return is_array($state) ? $state : [];
}

function synchy_store_nav_menu_repair_state(array $state): void
{
	$path = synchy_get_nav_menu_repair_state_path();
	$directory = dirname($path);

	if (wp_mkdir_p($directory)) {
		file_put_contents($path, (string) wp_json_encode($state));
	}

	update_option('synchy_nav_menu_repair_state', $state, false);
}

function synchy_delete_nav_menu_repair_state(): void
{
	$path = synchy_get_nav_menu_repair_state_path();

	if (is_file($path)) {
		@unlink($path);
	}

	delete_option('synchy_nav_menu_repair_state');
}

function synchy_prepare_sync_metadata_replacements(array $manifest): void
{
	global $wpdb;

	$postmeta_rows = synchy_get_manifest_table_rows_by_suffix($manifest, 'postmeta');

	if ($postmeta_rows === []) {
		return;
	}

	$pairs = [];

	foreach ($postmeta_rows as $row) {
		if (!is_array($row)) {
			continue;
		}

		$post_id = (int) ($row['post_id'] ?? 0);
		$meta_key = (string) ($row['meta_key'] ?? '');

		if ($post_id <= 0 || $meta_key === '') {
			continue;
		}

		if (!str_starts_with($meta_key, '_menu_item_') && !str_starts_with($meta_key, '_srfm_')) {
			continue;
		}

		$pairs[$post_id . "\n" . $meta_key] = [
			'post_id' => $post_id,
			'meta_key' => $meta_key,
		];
	}

	foreach ($pairs as $pair) {
		$wpdb->delete(
			$wpdb->postmeta,
			[
				'post_id' => (int) $pair['post_id'],
				'meta_key' => (string) $pair['meta_key'],
			],
			[
				'%d',
				'%s',
			]
		);
	}
}

function synchy_repair_synced_nav_menus(array $manifest, bool $is_final_batch = true): array
{
	global $wpdb;

	$terms = synchy_get_manifest_table_rows_by_suffix($manifest, 'terms');
	$term_taxonomy = synchy_get_manifest_table_rows_by_suffix($manifest, 'term_taxonomy');
	$relationships = synchy_get_manifest_table_rows_by_suffix($manifest, 'term_relationships');
	$posts = synchy_get_manifest_table_rows_by_suffix($manifest, 'posts');
	$postmeta = synchy_get_manifest_table_rows_by_suffix($manifest, 'postmeta');
	$options = synchy_get_manifest_table_rows_by_suffix($manifest, 'options');
	$incoming_sync_id = (string) ($manifest['syncId'] ?? '');
	$state = synchy_get_nav_menu_repair_state();

	if ($incoming_sync_id !== '' && (string) ($state['sync_id'] ?? '') !== $incoming_sync_id) {
		$state = ['sync_id' => $incoming_sync_id];
	}
	$state['terms'] = synchy_merge_nav_menu_repair_rows((array) ($state['terms'] ?? []), 'term_id', $terms);
	$state['term_taxonomy'] = synchy_merge_nav_menu_repair_rows((array) ($state['term_taxonomy'] ?? []), 'term_taxonomy_id', $term_taxonomy);
	$state['term_relationships'] = synchy_merge_nav_menu_repair_rows(
		(array) ($state['term_relationships'] ?? []),
		'object_id',
		array_filter($relationships, static fn($row): bool => is_array($row) && isset($row['term_taxonomy_id']))
	);
	$state['posts'] = synchy_merge_nav_menu_repair_rows(
		(array) ($state['posts'] ?? []),
		'ID',
		array_filter($posts, static fn($row): bool => is_array($row) && (string) ($row['post_type'] ?? '') === 'nav_menu_item')
	);
	$state['postmeta'] = synchy_merge_nav_menu_repair_rows(
		(array) ($state['postmeta'] ?? []),
		'meta_id',
		array_filter($postmeta, static fn($row): bool => is_array($row) && str_starts_with((string) ($row['meta_key'] ?? ''), '_menu_item_'))
	);
	$state['options'] = synchy_merge_nav_menu_repair_rows(
		(array) ($state['options'] ?? []),
		'option_name',
		array_filter($options, static fn($row): bool => is_array($row) && str_starts_with((string) ($row['option_name'] ?? ''), 'theme_mods_'))
	);

	$terms = array_values((array) ($state['terms'] ?? []));
	$term_taxonomy = array_values((array) ($state['term_taxonomy'] ?? []));
	$relationships = array_values((array) ($state['term_relationships'] ?? []));
	$posts = array_values((array) ($state['posts'] ?? []));
	$postmeta = array_values((array) ($state['postmeta'] ?? []));
	$options = array_values((array) ($state['options'] ?? []));

	if ($terms === [] || $term_taxonomy === [] || $relationships === []) {
		synchy_store_nav_menu_repair_state($state);
		return [
			'menusRepaired' => 0,
			'menuItemsRepaired' => 0,
			'locationsRepaired' => 0,
		];
	}

	if (!function_exists('wp_update_nav_menu_item')) {
		require_once ABSPATH . 'wp-admin/includes/nav-menu.php';
	}

	$terms_by_id = [];
	foreach ($terms as $term) {
		if (is_array($term) && isset($term['term_id'])) {
			$terms_by_id[(int) $term['term_id']] = $term;
		}
	}

	$nav_taxonomy_by_source_tt = [];
	foreach ($term_taxonomy as $taxonomy) {
		if (!is_array($taxonomy) || (string) ($taxonomy['taxonomy'] ?? '') !== 'nav_menu') {
			continue;
		}

		$source_tt_id = (int) ($taxonomy['term_taxonomy_id'] ?? 0);
		$source_term_id = (int) ($taxonomy['term_id'] ?? 0);

		if ($source_tt_id <= 0 || !isset($terms_by_id[$source_term_id])) {
			continue;
		}

		$nav_taxonomy_by_source_tt[$source_tt_id] = [
			'term_id' => $source_term_id,
			'term' => $terms_by_id[$source_term_id],
		];
	}

	if ($nav_taxonomy_by_source_tt === []) {
		synchy_store_nav_menu_repair_state($state);
		return [
			'menusRepaired' => 0,
			'menuItemsRepaired' => 0,
			'locationsRepaired' => 0,
		];
	}

	$source_item_ids_from_relationships = [];

	foreach ($relationships as $relationship) {
		if (!is_array($relationship)) {
			continue;
		}

		$source_tt_id = (int) ($relationship['term_taxonomy_id'] ?? 0);

		if (!isset($nav_taxonomy_by_source_tt[$source_tt_id])) {
			continue;
		}

		$object_id = (int) ($relationship['object_id'] ?? 0);

		if ($object_id > 0) {
			$source_item_ids_from_relationships[] = $object_id;
		}
	}

	$source_item_ids_from_relationships = array_values(array_unique($source_item_ids_from_relationships));

	if ($posts === [] && $source_item_ids_from_relationships !== []) {
		$posts = synchy_fetch_rows_by_ids($wpdb->posts, 'ID', $source_item_ids_from_relationships);
	}

	if ($postmeta === [] && $source_item_ids_from_relationships !== []) {
		$postmeta = synchy_fetch_rows_by_ids($wpdb->postmeta, 'post_id', $source_item_ids_from_relationships);
	}

	if ($options === []) {
		$options = array_values(array_filter(
			synchy_get_sync_option_rows(),
			static fn(array $row): bool => str_starts_with((string) ($row['option_name'] ?? ''), 'theme_mods_')
		));
	}

	$posts_by_id = [];
	foreach ($posts as $post) {
		if (is_array($post) && isset($post['ID'])) {
			$posts_by_id[(int) $post['ID']] = $post;
		}
	}

	$meta_by_post_id = [];
	foreach ($postmeta as $meta) {
		if (!is_array($meta)) {
			continue;
		}

		$post_id = (int) ($meta['post_id'] ?? 0);
		$meta_key = (string) ($meta['meta_key'] ?? '');

		if ($post_id <= 0 || $meta_key === '') {
			continue;
		}

		$meta_by_post_id[$post_id][$meta_key] = maybe_unserialize($meta['meta_value'] ?? '');
	}

	$source_menu_to_destination = [];
	$menus_repaired = 0;
	$items_repaired = 0;

	foreach ($nav_taxonomy_by_source_tt as $source_tt_id => $menu_data) {
		$term = (array) ($menu_data['term'] ?? []);
		$name = (string) ($term['name'] ?? '');
		$slug = (string) ($term['slug'] ?? '');

		if ($name === '') {
			continue;
		}

		$menu = $slug !== '' ? wp_get_nav_menu_object($slug) : false;

		if (!$menu) {
			$menu = wp_get_nav_menu_object($name);
		}

		if (!$menu) {
			$created = wp_create_nav_menu($name);

			if (is_wp_error($created)) {
				continue;
			}

			$menu = wp_get_nav_menu_object((int) $created);
		}

		if (!$menu) {
			continue;
		}

		$destination_menu_id = (int) $menu->term_id;
		$source_menu_to_destination[(int) ($menu_data['term_id'] ?? 0)] = $destination_menu_id;
		$menus_repaired++;

		$source_item_ids = [];

		foreach ($relationships as $relationship) {
			if (!is_array($relationship) || (int) ($relationship['term_taxonomy_id'] ?? 0) !== (int) $source_tt_id) {
				continue;
			}

			$source_item_ids[] = (int) ($relationship['object_id'] ?? 0);
		}

		$source_item_ids = array_values(array_unique(array_filter($source_item_ids)));

		// Pruning destination items that look orphaned is only safe once
		// $source_item_ids reflects the *complete* current membership of this
		// menu. Mid-batch, it's only a partial view -- deleting against it
		// would wipe out real items whose relationship row is simply still
		// in transit in a later batch.
		if ($is_final_batch) {
			$existing_destination_items = wp_get_nav_menu_items($destination_menu_id, ['nopaging' => true, 'post_status' => 'any']);
			if (is_array($existing_destination_items)) {
				foreach ($existing_destination_items as $existing_item) {
					if (!in_array((int) $existing_item->ID, $source_item_ids, true)) {
						wp_delete_post((int) $existing_item->ID, true);
					}
				}
			}
		}

		usort(
			$source_item_ids,
			static function (int $left, int $right) use ($posts_by_id): int {
				$left_order = (int) ($posts_by_id[$left]['menu_order'] ?? 0);
				$right_order = (int) ($posts_by_id[$right]['menu_order'] ?? 0);

				if ($left_order === $right_order) {
					return $left <=> $right;
				}

				if ($left_order <= 0) {
					return -1;
				}

				if ($right_order <= 0) {
					return 1;
				}

				return $left_order <=> $right_order;
			}
		);

		foreach ($source_item_ids as $index => $source_item_id) {
			$post = (array) ($posts_by_id[$source_item_id] ?? []);

			if ((string) ($post['post_type'] ?? '') !== 'nav_menu_item') {
				continue;
			}

			$meta = (array) ($meta_by_post_id[$source_item_id] ?? []);
			$item_id = wp_update_nav_menu_item(
				$destination_menu_id,
				$source_item_id,
				[
					'menu-item-db-id' => $source_item_id,
					'menu-item-object-id' => (int) ($meta['_menu_item_object_id'] ?? 0),
					'menu-item-object' => (string) ($meta['_menu_item_object'] ?? ''),
					'menu-item-parent-id' => (int) ($meta['_menu_item_menu_item_parent'] ?? 0),
					'menu-item-position' => $index + 1,
					'menu-item-type' => (string) ($meta['_menu_item_type'] ?? 'custom'),
					'menu-item-title' => (string) ($post['post_title'] ?? ''),
					'menu-item-url' => (string) ($meta['_menu_item_url'] ?? ''),
					'menu-item-description' => (string) ($post['post_content'] ?? ''),
					'menu-item-attr-title' => (string) ($post['post_excerpt'] ?? ''),
					'menu-item-target' => (string) ($meta['_menu_item_target'] ?? ''),
					'menu-item-classes' => implode(' ', array_filter((array) ($meta['_menu_item_classes'] ?? []), 'strlen')),
					'menu-item-xfn' => (string) ($meta['_menu_item_xfn'] ?? ''),
					'menu-item-status' => (string) ($post['post_status'] ?? 'publish'),
				]
			);

			if (!is_wp_error($item_id) && (int) $item_id > 0) {
				$items_repaired++;
			}
		}
	}

	$locations_repaired = 0;

	foreach ($options as $option) {
		if (!is_array($option)) {
			continue;
		}

		$option_name = (string) ($option['option_name'] ?? '');

		if (!str_starts_with($option_name, 'theme_mods_')) {
			continue;
		}

		$value = maybe_unserialize($option['option_value'] ?? '');

		if (!is_array($value) || empty($value['nav_menu_locations']) || !is_array($value['nav_menu_locations'])) {
			continue;
		}

		foreach ($value['nav_menu_locations'] as $location => $source_menu_id) {
			$source_menu_id = (int) $source_menu_id;

			if (isset($source_menu_to_destination[$source_menu_id])) {
				$value['nav_menu_locations'][$location] = $source_menu_to_destination[$source_menu_id];
				$locations_repaired++;
			}
		}

		update_option($option_name, $value);
	}

	$standalone_locations = get_option('nav_menu_locations', []);

	if (is_array($standalone_locations) && $standalone_locations !== [] && $source_menu_to_destination !== []) {
		$changed = false;

		foreach ($standalone_locations as $location => $source_menu_id) {
			$source_menu_id = (int) $source_menu_id;

			if (isset($source_menu_to_destination[$source_menu_id])) {
				$standalone_locations[$location] = $source_menu_to_destination[$source_menu_id];
				$locations_repaired++;
				$changed = true;
			}
		}

		if ($changed) {
			update_option('nav_menu_locations', $standalone_locations);
		}
	}

	$current_locations = get_theme_mod('nav_menu_locations', []);

	if (is_array($current_locations) && count($source_menu_to_destination) === 1) {
		$destination_menu_id = (int) reset($source_menu_to_destination);
		$registered_locations = get_registered_nav_menus();

		foreach ($registered_locations as $location => $_label) {
			$current_menu_id = (int) ($current_locations[$location] ?? 0);

			if ($current_menu_id <= 0 || !wp_get_nav_menu_object($current_menu_id)) {
				$current_locations[$location] = $destination_menu_id;
				$locations_repaired++;
			}
		}

		set_theme_mod('nav_menu_locations', $current_locations);
	}

	if ($menus_repaired > 0) {
		clean_term_cache(array_values($source_menu_to_destination), 'nav_menu');
	}

	if ($menus_repaired > 0 && $items_repaired > 0) {
		synchy_delete_nav_menu_repair_state();
	} else {
		synchy_store_nav_menu_repair_state($state);
	}

	return [
		'menusRepaired' => $menus_repaired,
		'menuItemsRepaired' => $items_repaired,
		'locationsRepaired' => $locations_repaired,
	];
}

function synchy_validate_sync_zip_entries(ZipArchive $zip)
{
	$allowed = [];
	$has_manifest = false;
	$has_sql = false;

	for ($index = 0; $index < $zip->numFiles; $index++) {
		$name = wp_normalize_path((string) $zip->getNameIndex($index));

		if ($name === '' || str_contains($name, '../') || str_starts_with($name, '/')) {
			return new WP_Error('synchy_sync_zip_invalid_path', __('The Sync package contains an invalid file path.', 'synchy'));
		}

		if (
			!str_starts_with($name, 'plugins/')
			&& !str_starts_with($name, 'themes/')
			&& !str_starts_with($name, 'uploads/')
			&& !str_starts_with($name, 'mu-plugins/')
			&& !str_starts_with($name, '.synchy-sync/')
		) {
			return new WP_Error(
				'synchy_sync_zip_invalid_scope',
				sprintf(
					/* translators: %s: zip entry path */
					__('The Sync package contains a disallowed path: %s', 'synchy'),
					$name
				)
			);
		}

		foreach (['uploads/synchy-backups/', 'uploads/synchy-import/', 'uploads/synchy-site-sync/', 'uploads/synchy-sync/'] as $protected_upload_prefix) {
			if (str_starts_with($name, $protected_upload_prefix)) {
				return new WP_Error('synchy_sync_zip_uploads_disallowed', __('The Sync package contains protected Synchy upload workspace files.', 'synchy'));
			}
		}

		if (synchy_is_live_owned_upload_path($name, synchy_get_live_owned_upload_dirs())) {
			return new WP_Error('synchy_sync_zip_live_owned_dir', sprintf(
				/* translators: %s: zip entry path */
				__('The Sync package contains a file inside an upload folder this site owns: %s', 'synchy'),
				$name
			));
		}

		if (str_starts_with($name, 'plugins/ajcore/') && !synchy_is_ajcore_code_path($name)) {
			return new WP_Error('synchy_sync_zip_ajcore_runtime_disallowed', __('The Sync package contains AJ Core runtime or environment files, which are protected on the destination site.', 'synchy'));
		}

		if ($name === '.synchy-sync/db/manifest.json') {
			$has_manifest = true;
		}

		if ($name === '.synchy-sync/db/delta.sql') {
			$has_sql = true;
		}

		$allowed[] = $name;
	}

	if (!$has_manifest || !$has_sql) {
		return new WP_Error('synchy_sync_zip_missing_meta', __('The Sync package is missing its manifest or SQL metadata.', 'synchy'));
	}

	return $allowed;
}

/**
 * Phase 1 of applying a package: unpack only the manifest and SQL into a folder unique to this
 * request (they used to share one fixed wp-content/.synchy-sync/ folder that every request also
 * deleted, so overlapping requests clobbered each other -- the intermittent "could not extract" /
 * "could not decode manifest" errors). Nothing is written to plugins, themes, uploads or
 * mu-plugins yet: the database rules run first, and only then does phase 2 write the files, so a
 * push the rules stop leaves the site exactly as it was.
 */
function synchy_extract_sync_package_meta(string $zip_path)
{
	$zip = new ZipArchive();

	if ($zip->open($zip_path) !== true) {
		return new WP_Error('synchy_sync_zip_open_failed', __('Synchy could not open the uploaded Sync package.', 'synchy'));
	}

	$entries = synchy_validate_sync_zip_entries($zip);

	if (is_wp_error($entries)) {
		$zip->close();
		return $entries;
	}

	$meta_root = wp_normalize_path(WP_CONTENT_DIR . '/.synchy-sync-' . wp_generate_password(12, false, false));
	$content_entries = [];
	$meta_entries = [];

	foreach ($entries as $entry) {
		if (str_starts_with((string) $entry, '.synchy-sync/')) {
			$meta_entries[] = $entry;
		} else {
			$content_entries[] = $entry;
		}
	}

	if (!wp_mkdir_p($meta_root)) {
		$zip->close();
		return new WP_Error('synchy_sync_extract_failed', __('Synchy could not create a working folder in wp-content on the destination site.', 'synchy'));
	}

	$extracted = $zip->extractTo($meta_root, $meta_entries);
	$status = $extracted ? '' : (string) $zip->getStatusString();
	$zip->close();

	if (!$extracted) {
		synchy_rrmdir($meta_root);

		return new WP_Error(
			'synchy_sync_extract_failed',
			sprintf(
				/* translators: %s: ZipArchive status */
				__('Synchy could not extract the Sync package into wp-content. %s', 'synchy'),
				$status
			)
		);
	}

	return [
		'manifest_path' => wp_normalize_path($meta_root . '/.synchy-sync/db/manifest.json'),
		'sql_path' => wp_normalize_path($meta_root . '/.synchy-sync/db/delta.sql'),
		'meta_root' => $meta_root,
		'content_entries' => $content_entries,
	];
}

/** Phase 2: write the package's files (plugins, themes, uploads, mu-plugins) into wp-content. */
function synchy_extract_sync_package_content(string $zip_path, array $content_entries)
{
	if ($content_entries === []) {
		return true;
	}

	$zip = new ZipArchive();

	if ($zip->open($zip_path) !== true) {
		return new WP_Error('synchy_sync_zip_open_failed', __('Synchy could not open the uploaded Sync package.', 'synchy'));
	}

	$extracted = $zip->extractTo(WP_CONTENT_DIR, $content_entries);
	$status = $extracted ? '' : (string) $zip->getStatusString();
	$zip->close();

	return $extracted ? true : new WP_Error(
		'synchy_sync_extract_failed',
		sprintf(
			/* translators: %s: ZipArchive status */
			__('Synchy could not extract the Sync package into wp-content. %s', 'synchy'),
			$status
		)
	);
}

function synchy_clear_sync_caches(): void
{
	if (function_exists('wp_cache_flush')) {
		wp_cache_flush();
	}

	if (function_exists('wp_clean_themes_cache')) {
		wp_clean_themes_cache();
	}

	if (function_exists('delete_expired_transients')) {
		delete_expired_transients();
	}

	if (has_action('litespeed_purge_all')) {
		do_action('litespeed_purge_all');
	}

	if (has_action('litespeed_purge_all_object')) {
		do_action('litespeed_purge_all_object');
	}
}

/**
 * Top-level wp-content directories a Sync package may upload to (see
 * synchy_validate_sync_zip_entries()) and therefore delete from. These roots
 * themselves are never deleted or pruned.
 */
function synchy_get_sync_deleted_path_roots(): array
{
	return ['plugins', 'themes', 'uploads', 'mu-plugins'];
}

/**
 * Structural check only: returns the normalized wp-content-relative path, or a
 * WP_Error naming the offending path when it is empty, absolute, traverses with
 * "..", or sits outside the Sync file scopes. Whether a well-formed path is
 * protected is a separate question -- see synchy_is_sync_file_excluded().
 */
function synchy_validate_sync_deleted_path(string $raw_path): string|WP_Error
{
	$normalized = wp_normalize_path($raw_path);
	$invalid = static fn(): WP_Error => new WP_Error(
		'synchy_sync_deleted_path_invalid',
		sprintf(
			/* translators: %s: deleted path from the Sync manifest */
			__('The Sync package contains an invalid deleted file path: %s', 'synchy'),
			$raw_path === '' ? '(empty)' : $raw_path
		)
	);

	if (
		$normalized === ''
		|| str_contains($normalized, "\0")
		|| str_starts_with($normalized, '/')
		|| preg_match('#^[A-Za-z]:/#', $normalized)
		|| str_contains($normalized, '://')
	) {
		return $invalid();
	}

	$segments = explode('/', $normalized);

	foreach ($segments as $segment) {
		if ($segment === '' || $segment === '.' || $segment === '..') {
			return $invalid();
		}
	}

	if (count($segments) < 2 || !in_array($segments[0], synchy_get_sync_deleted_path_roots(), true)) {
		return $invalid();
	}

	return $normalized;
}

function synchy_is_allowed_sync_deleted_path(string $relative_path): bool
{
	$relative_path = synchy_validate_sync_deleted_path($relative_path);

	// Same rule the sender uses to decide what never gets uploaded, so a Sync can
	// never delete anything Synchy protects from being overwritten.
	return !is_wp_error($relative_path) && !synchy_is_sync_file_excluded($relative_path);
}

function synchy_get_sync_deleted_absolute_path(string $relative_path): string
{
	return synchy_is_allowed_sync_deleted_path($relative_path)
		? wp_normalize_path(trailingslashit(WP_CONTENT_DIR) . wp_normalize_path($relative_path))
		: '';
}

function synchy_deactivate_plugins_for_deleted_sync_path(string $relative_path): void
{
	$relative_path = ltrim(wp_normalize_path($relative_path), '/');

	// Only regular plugins are "activated"; mu-plugins, themes and uploads return here.
	if (!str_starts_with($relative_path, 'plugins/')) {
		return;
	}

	if (!function_exists('is_plugin_active') || !function_exists('deactivate_plugins')) {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
	}

	$plugin_relative = ltrim(substr($relative_path, strlen('plugins/')), '/');

	if ($plugin_relative === '') {
		return;
	}

	// Only losing the plugin's main file means the plugin is gone. A plugin update routinely deletes
	// other files (e.g. hashed JS bundles such as Site Kit's) and must leave it active here: a later
	// Sync would not turn it back on, because active_plugins did not change on the source.
	foreach ((array) get_option('active_plugins', []) as $active_plugin) {
		$active_plugin = wp_normalize_path((string) $active_plugin);

		if ($active_plugin === '') {
			continue;
		}

		if ($active_plugin === $plugin_relative) {
			deactivate_plugins($active_plugin, true, false);
		}
	}
}

function synchy_prune_empty_sync_deleted_parent_dirs(array $deleted_paths): int
{
	$candidate_dirs = [];

	foreach ($deleted_paths as $relative_path) {
		$relative_path = (string) $relative_path;

		if (!synchy_is_allowed_sync_deleted_path($relative_path)) {
			continue;
		}

		$dir = wp_normalize_path(dirname(wp_normalize_path($relative_path)));

		// Stop at the scope root: wp-content/mu-plugins (like plugins/themes/uploads)
		// must survive even when the last file in it was deleted.
		while ($dir !== '.' && $dir !== '' && !in_array($dir, synchy_get_sync_deleted_path_roots(), true)) {
			$candidate_dirs[$dir] = true;
			$dir = wp_normalize_path(dirname($dir));
		}
	}

	$dirs = array_keys($candidate_dirs);
	usort($dirs, static fn(string $left, string $right): int => strlen($right) <=> strlen($left));
	$removed = 0;

	foreach ($dirs as $relative_dir) {
		$absolute_dir = synchy_get_sync_deleted_absolute_path($relative_dir);

		if ($absolute_dir === '' || !is_dir($absolute_dir)) {
			continue;
		}

		$items = @scandir($absolute_dir);

		if ($items === false) {
			continue;
		}

		$items = array_values(array_diff($items, ['.', '..']));

		if ($items !== []) {
			continue;
		}

		if (@rmdir($absolute_dir)) {
			$removed++;
		}
	}

	return $removed;
}

function synchy_count_files_in_directory(string $path): int
{
	if ($path === '' || !is_dir($path)) {
		return 0;
	}

	$count = 0;
	$iterator = new RecursiveIteratorIterator(
		new RecursiveDirectoryIterator($path, FilesystemIterator::SKIP_DOTS),
		RecursiveIteratorIterator::SELF_FIRST
	);

	foreach ($iterator as $item) {
		if ($item->isFile()) {
			$count++;
		}
	}

	return $count;
}

function synchy_prune_unmanaged_sync_theme_directories(array $manifest): array|WP_Error
{
	$selected_scopes = array_map('strval', (array) ($manifest['scopes']['selected'] ?? []));

	if (!in_array('files_themes', $selected_scopes, true)) {
		return [
			'deletedFiles' => 0,
			'deletedDirs' => 0,
			'deletedThemeDirs' => [],
		];
	}

	$managed_themes = array_values(array_unique(array_filter(array_map(
		static fn($theme): string => sanitize_file_name((string) $theme),
		(array) ($manifest['files']['managedTopLevelEntries']['themes'] ?? [])
	), static fn(string $theme): bool => $theme !== '')));

	if ($managed_themes === []) {
		return [
			'deletedFiles' => 0,
			'deletedDirs' => 0,
			'deletedThemeDirs' => [],
		];
	}

	$themes_root = wp_normalize_path(WP_CONTENT_DIR . '/themes');
	$destination_themes = synchy_get_sync_top_level_directories($themes_root);
	$managed_lookup = array_fill_keys($managed_themes, true);
	$active_themes = array_fill_keys(synchy_get_sync_active_theme_slugs(), true);
	$deleted_files = 0;
	$deleted_dirs = 0;
	$deleted_theme_dirs = [];

	foreach ($destination_themes as $theme) {
		if (isset($managed_lookup[$theme]) || isset($active_themes[$theme])) {
			continue;
		}

		$absolute_path = wp_normalize_path(trailingslashit($themes_root) . $theme);

		if ($absolute_path === $themes_root || !is_dir($absolute_path)) {
			continue;
		}

		$deleted_files += synchy_count_files_in_directory($absolute_path);
		synchy_rrmdir($absolute_path);

		if (is_dir($absolute_path)) {
			return new WP_Error(
				'synchy_sync_theme_prune_failed',
				sprintf(
					/* translators: %s: theme directory */
					__('Synchy could not remove the unmanaged destination theme directory %s.', 'synchy'),
					$theme
				)
			);
		}

		$deleted_dirs++;
		$deleted_theme_dirs[] = $theme;
	}

	return [
		'deletedFiles' => $deleted_files,
		'deletedDirs' => $deleted_dirs,
		'deletedThemeDirs' => $deleted_theme_dirs,
	];
}

function synchy_apply_sync_deleted_paths(array $manifest): array|WP_Error
{
	$requested_paths = array_values(array_unique(array_map(
		'strval',
		(array) (($manifest['files']['deletedPaths'] ?? []))
	)));
	$deletable_paths = [];
	$skipped_protected_paths = [];

	// Validate the whole list before touching the filesystem, so a malformed path
	// can't leave the destination with only half of the deletions applied.
	foreach ($requested_paths as $raw_path) {
		$relative_path = synchy_validate_sync_deleted_path($raw_path);

		if (is_wp_error($relative_path)) {
			return $relative_path;
		}

		if (synchy_is_sync_file_excluded($relative_path)) {
			$skipped_protected_paths[] = $relative_path;
			continue;
		}

		$deletable_paths[] = $relative_path;
	}

	$deletable_paths = array_values(array_unique($deletable_paths));
	$skipped_protected_paths = array_values(array_unique($skipped_protected_paths));
	$skipped_non_file_paths = [];
	$deleted_files = 0;

	foreach ($deletable_paths as $relative_path) {
		$absolute_path = synchy_get_sync_deleted_absolute_path($relative_path);

		if ($absolute_path === '') {
			continue;
		}

		// A path that is a directory on the destination (e.g. "mu-plugins/_disabled")
		// is never removed recursively; it only goes away via empty-dir pruning below.
		if (is_dir($absolute_path) && !is_link($absolute_path)) {
			$skipped_non_file_paths[] = $relative_path;
			continue;
		}

		synchy_deactivate_plugins_for_deleted_sync_path($relative_path);

		if ((is_file($absolute_path) || is_link($absolute_path)) && @unlink($absolute_path)) {
			$deleted_files++;
		}
	}

	$deleted_dirs = synchy_prune_empty_sync_deleted_parent_dirs($deletable_paths);
	$theme_prune = synchy_prune_unmanaged_sync_theme_directories($manifest);

	if (is_wp_error($theme_prune)) {
		return $theme_prune;
	}

	return [
		'deletedFiles' => $deleted_files + (int) ($theme_prune['deletedFiles'] ?? 0),
		'deletedDirs' => $deleted_dirs + (int) ($theme_prune['deletedDirs'] ?? 0),
		'deletedPaths' => $deletable_paths,
		'deletedThemeDirs' => (array) ($theme_prune['deletedThemeDirs'] ?? []),
		'skippedProtectedCount' => count($skipped_protected_paths),
		'skippedProtectedPaths' => array_slice($skipped_protected_paths, 0, 40),
		'skippedNonFileCount' => count($skipped_non_file_paths),
		'skippedNonFilePaths' => array_slice($skipped_non_file_paths, 0, 40),
	];
}

/**
 * Rule B for deletions: an ID the source says was deleted locally must never delete a customer file
 * that this site owns. Pure so it can be tested; $customer_ids come from table membership.
 */
function synchy_filter_deletable_post_ids(array $post_ids, array $customer_ids): array
{
	$customer = array_flip(array_map('intval', $customer_ids));

	return array_values(array_filter(array_map('intval', $post_ids), static fn(int $id): bool => $id > 0 && !isset($customer[$id])));
}

function synchy_apply_sync_deleted_posts(array $manifest): array
{
	$post_ids = array_values(array_unique(array_filter(
		array_map(static fn($id): int => (int) $id, (array) ($manifest['database']['deletedPostIds'] ?? [])),
		static fn(int $id): bool => $id > 0
	)));

	if (!function_exists('wp_delete_post')) {
		require_once ABSPATH . 'wp-admin/includes/post.php';
	}

	$deleted = 0;

	$post_ids = synchy_filter_deletable_post_ids($post_ids, synchy_get_customer_file_ids($post_ids));

	foreach ($post_ids as $post_id) {
		if (get_post($post_id) === null) {
			continue;
		}

		// Force-delete (skip Trash) and let core cascade postmeta, comments, term
		// relationships, and -- for attachments -- the underlying file. This is the
		// same file the deletedPaths pass would already be removing for Uploads, so
		// this is not a second deletion path for the file, only for its post row.
		if (wp_delete_post($post_id, true) !== false) {
			$deleted++;
		}
	}

	return [
		'deletedPosts' => $deleted,
		'deletedPostIds' => $post_ids,
	];
}

/**
 * The actual destructive step of Purge & Sync, run on the destination. Deliberately its own
 * function/endpoint, never reachable through the normal Sync pipeline -- every input is
 * re-validated here regardless of what the caller claims, because this is the one place in the
 * whole plugin that permanently removes content the destination created on its own.
 */
function synchy_apply_site_purge(array $post_ids, array $page_ids, array $plugin_folders): array
{
	if (!function_exists('wp_delete_post')) {
		require_once ABSPATH . 'wp-admin/includes/post.php';
	}

	$deleted_posts = 0;

	foreach (array_unique(array_map('intval', $post_ids)) as $post_id) {
		if ($post_id <= 0) {
			continue;
		}

		$post = get_post($post_id);

		if ($post === null || $post->post_type !== 'post') {
			continue;
		}

		if (wp_delete_post($post_id, true) !== false) {
			$deleted_posts++;
		}
	}

	$deleted_pages = 0;

	foreach (array_unique(array_map('intval', $page_ids)) as $page_id) {
		if ($page_id <= 0) {
			continue;
		}

		$page = get_post($page_id);

		if ($page === null || $page->post_type !== 'page') {
			continue;
		}

		if (wp_delete_post($page_id, true) !== false) {
			$deleted_pages++;
		}
	}

	$protected = synchy_get_protected_plugin_folder_names();
	$plugin_dir = wp_normalize_path(WP_CONTENT_DIR . '/plugins');
	$deleted_plugin_folders = [];

	foreach (array_unique(array_map('sanitize_file_name', $plugin_folders)) as $folder) {
		if ($folder === '' || in_array($folder, $protected, true)) {
			continue;
		}

		$folder_path = wp_normalize_path($plugin_dir . '/' . $folder);

		// Must resolve to a direct child of the plugins directory -- refuses anything that
		// escapes it (../), and refuses if it somehow isn't actually inside plugins/ at all.
		if (dirname($folder_path) !== $plugin_dir || !is_dir($folder_path)) {
			continue;
		}

		if (function_exists('deactivate_plugins')) {
			foreach ((array) get_option('active_plugins', []) as $active_plugin) {
				if (str_starts_with((string) $active_plugin, $folder . '/')) {
					deactivate_plugins((string) $active_plugin, true, false);
				}
			}
		}

		synchy_rrmdir($folder_path);

		// synchy_rrmdir() returns void, so success is confirmed by the directory actually
		// being gone afterward rather than trusting a return value that doesn't exist.
		clearstatcache(true, $folder_path);

		if (!is_dir($folder_path)) {
			$deleted_plugin_folders[] = $folder;
		}
	}

	return [
		'deletedPosts' => $deleted_posts,
		'deletedPages' => $deleted_pages,
		'deletedPluginFolders' => $deleted_plugin_folders,
	];
}

function synchy_handle_remote_sync_request(WP_REST_Request $request)
{
	if (synchy_is_sync_disabled()) {
		return new WP_Error(
			'synchy_sync_disabled',
			__('Incoming Sync is disabled on this site. Turn it off in the "This site is" panel to allow it.', 'synchy'),
			['status' => 403]
		);
	}

	if (!class_exists('ZipArchive')) {
		return new WP_Error('synchy_sync_zip_missing', __('ZipArchive is not available on the destination site.', 'synchy'), ['status' => 500]);
	}

	if (function_exists('wp_raise_memory_limit')) {
		wp_raise_memory_limit('admin');
	}

	if (function_exists('set_time_limit')) {
		@set_time_limit(0);
	}

	$temp_dir = synchy_prepare_sync_temp_dir('incoming');

	if (is_wp_error($temp_dir)) {
		return new WP_Error($temp_dir->get_error_code(), $temp_dir->get_error_message(), ['status' => 500]);
	}

	$meta_root = '';

	try {
		$filename = sanitize_file_name((string) $request->get_header('X-Syncy-Filename'));

		if ($filename === '') {
			$filename = 'sync-package.zip';
		}

		$zip_path = wp_normalize_path(trailingslashit($temp_dir) . $filename);
		$body = $request->get_body();

		if ($body === '') {
			return new WP_Error('synchy_sync_request_empty', __('Synchy received an empty Sync package.', 'synchy'), ['status' => 400]);
		}

		if (file_put_contents($zip_path, $body) === false) {
			return new WP_Error('synchy_sync_request_write_failed', __('Synchy could not save the uploaded Sync package on the destination site.', 'synchy'), ['status' => 500]);
		}

		$extract = synchy_extract_sync_package_meta($zip_path);

		if (is_wp_error($extract)) {
			return new WP_Error($extract->get_error_code(), $extract->get_error_message(), ['status' => 400]);
		}

		$meta_root = (string) ($extract['meta_root'] ?? '');
		$manifest_path = (string) ($extract['manifest_path'] ?? '');

		if ($manifest_path === '' || !is_readable($manifest_path)) {
			return new WP_Error('synchy_sync_manifest_missing', __('Synchy could not find the uploaded Sync manifest on the destination site.', 'synchy'), ['status' => 400]);
		}

		$manifest = json_decode((string) file_get_contents($manifest_path), true);

		if (!is_array($manifest)) {
			return new WP_Error('synchy_sync_manifest_invalid', __('Synchy could not decode the uploaded Sync manifest.', 'synchy'), ['status' => 400]);
		}

		$sql_path = wp_normalize_path(trailingslashit($temp_dir) . 'apply.sql');
		$prepared_sql = synchy_build_sync_sql_from_manifest($manifest, $sql_path);

		if (is_wp_error($prepared_sql)) {
			return new WP_Error($prepared_sql->get_error_code(), $prepared_sql->get_error_message(), ['status' => 500]);
		}

		// Customer-file rules (E1, E3, E4): abort before anything is written.
		$violations = synchy_find_customer_file_violations((array) ($prepared_sql['tables'] ?? []), $manifest);

		if ($violations !== []) {
			return new WP_Error(
				'synchy_customer_file_protected',
				sprintf(
					/* translators: 1: violation count, 2: first violations */
					__('Sync stopped: %1$d row(s) would touch customer files or protected storage data on this site. Nothing was applied. %2$s', 'synchy'),
					count($violations),
					implode('; ', array_slice($violations, 0, 6))
				),
				['status' => 409]
			);
		}

		// ID ownership for posts (E6, E7) and terms / form definitions (E6, E8): abort before anything is written.
		$id_violations = array_merge(
			synchy_find_post_id_violations((array) ($prepared_sql['tables'] ?? [])),
			synchy_find_table_id_violations((array) ($prepared_sql['tables'] ?? []))
		);

		if ($id_violations !== []) {
			return new WP_Error(
				'synchy_post_id_collision',
				sprintf(
					/* translators: 1: first violations */
					__('Sync stopped: record IDs from the other site would collide with this site\'s records or move its ID counters into the other site\'s range. Nothing was applied. %s', 'synchy'),
					implode('; ', array_slice($id_violations, 0, 4))
				),
				['status' => 409]
			);
		}

		$health_before = synchy_get_customer_file_health();

		// Rules passed: only now are the package's files written (phase 2 of the extraction).
		$content_written = synchy_extract_sync_package_content($zip_path, (array) ($extract['content_entries'] ?? []));

		if (is_wp_error($content_written)) {
			return new WP_Error($content_written->get_error_code(), $content_written->get_error_message(), ['status' => 400]);
		}

		// Rows are written by ID and simply overwrite whatever this site has at that ID.
		synchy_prepare_sync_metadata_replacements($manifest);
		$executed = synchy_execute_sync_sql_file($sql_path);

		if (is_wp_error($executed)) {
			return new WP_Error($executed->get_error_code(), $executed->get_error_message(), ['status' => 500]);
		}

		// Statements actually run must match what the manifest called for -- a silent shortfall
		// here once dropped every table after the first while the receipt still said "success".
		if ((int) $executed !== (int) ($prepared_sql['expectedStatements'] ?? $executed)) {
			return new WP_Error(
				'synchy_sync_sql_statement_mismatch',
				sprintf(
					/* translators: 1: statements run, 2: statements expected */
					__('Synchy ran %1$d database statements but the Sync package called for %2$d. Nothing further was applied.', 'synchy'),
					(int) $executed,
					(int) $prepared_sql['expectedStatements']
				),
				['status' => 500]
			);
		}

		$scope_part_index = (int) $request->get_header('X-Syncy-Scope-Part-Index');
		$scope_part_total = (int) $request->get_header('X-Syncy-Scope-Part-Total');
		// Full Sync sends db_taxonomies (and other scopes) as several parts
		// when a table exceeds the per-batch row limit. Only the last part
		// carries a complete accumulated view of a menu's term_relationships,
		// so pruning destination menu items that appear "missing" must wait
		// for it -- otherwise items whose relationship row hasn't arrived yet
		// look orphaned and get deleted. Requests without these headers (the
		// regular single-manifest Push) always carry the complete picture.
		$is_final_sync_batch = $scope_part_index <= 0 || $scope_part_total <= 0 || $scope_part_index >= $scope_part_total;

		$applied_option_rows = synchy_apply_sync_option_rows((array) ($prepared_sql['optionRows'] ?? []));
		$nav_menu_repair = synchy_repair_synced_nav_menus($manifest, $is_final_sync_batch);
		$deleted_result = synchy_apply_sync_deleted_paths($manifest);

		if (is_wp_error($deleted_result)) {
			return new WP_Error($deleted_result->get_error_code(), $deleted_result->get_error_message(), ['status' => 400]);
		}

		$deleted_posts_result = synchy_apply_sync_deleted_posts($manifest);
		$health_after = synchy_get_customer_file_health();
		$health_increases = synchy_customer_file_health_increases($health_before, $health_after);
		$customer_file_health = ['before' => $health_before, 'after' => $health_after, 'increased' => $health_increases];
		$skipped_deletions_note = '';

		if ($health_increases !== []) {
			// Any increase is a bug to investigate, so say it in the receipt the source shows.
			$skipped_deletions_note .= ' ' . sprintf(
				/* translators: %s: metric names with before and after counts */
				__('WARNING: customer file health got worse: %s.', 'synchy'),
				implode(', ', array_map(static fn(string $metric, array $change): string => $metric . ' ' . $change['before'] . ' -> ' . $change['after'], array_keys($health_increases), $health_increases))
			);
		}

		if ((int) ($deleted_result['skippedProtectedCount'] ?? 0) > 0) {
			$skipped_deletions_note .= ' ' . sprintf(
				/* translators: 1: skipped count, 2: comma-separated paths */
				__('Skipped %1$d protected deleted paths: %2$s.', 'synchy'),
				(int) $deleted_result['skippedProtectedCount'],
				implode(', ', (array) ($deleted_result['skippedProtectedPaths'] ?? []))
			);
		}

		if ((int) ($deleted_result['skippedNonFileCount'] ?? 0) > 0) {
			$skipped_deletions_note .= ' ' . sprintf(
				/* translators: 1: skipped count, 2: comma-separated paths */
				__('Left %1$d deleted paths that are directories on the destination: %2$s.', 'synchy'),
				(int) $deleted_result['skippedNonFileCount'],
				implode(', ', (array) ($deleted_result['skippedNonFilePaths'] ?? []))
			);
		}

		// Any PHP file this Sync just wrote (plugin/theme code, not just Sentinel's own self-update
		// path above) can be served stale by the same opcache/LiteSpeed caching until this runs.
		if ((int) ($manifest['files']['count'] ?? 0) > 0) {
			synchy_bust_destination_code_caches();
		}

		$synced_at = max(0, (int) ($manifest['syncedAt'] ?? time()));
		$files_synced = (int) ($manifest['files']['count'] ?? 0);
		$db_rows_synced = (int) ($prepared_sql['totalRows'] ?? 0);
		$mode = (string) ($manifest['mode'] ?? ($synced_at > 0 ? 'delta' : 'baseline'));
		$site_version = !empty($manifest['siteVersion']) && is_array($manifest['siteVersion'])
			? synchy_normalize_site_sync_version($manifest['siteVersion'])
			: synchy_get_site_sync_version();

		synchy_set_sync_last_time($synced_at);
		synchy_set_sync_status([
			'status' => 'success',
			'mode' => $mode,
			'filesSynced' => $files_synced,
			'dbRowsSynced' => $db_rows_synced,
			'durationSeconds' => 0,
			'destinationUrl' => home_url('/'),
			'at' => gmdate('c'),
			'lastSyncTime' => $synced_at,
			'siteVersion' => $site_version,
			'message' => sprintf(
				/* translators: 1: file count, 2: row count, 3: deleted file count, 4: deleted post count */
				__('Applied Sync with %1$d files, %2$d DB rows, %3$d deleted files, and %4$d deleted posts on the destination site.', 'synchy'),
				$files_synced,
				$db_rows_synced,
				(int) ($deleted_result['deletedFiles'] ?? 0),
				(int) ($deleted_posts_result['deletedPosts'] ?? 0)
			) . $skipped_deletions_note,
			'optionRowsApplied' => $applied_option_rows,
			'navMenuRepair' => $nav_menu_repair,
			'customerFileHealth' => $customer_file_health,
			'deletedFiles' => (int) ($deleted_result['deletedFiles'] ?? 0),
			'deletedDirs' => (int) ($deleted_result['deletedDirs'] ?? 0),
			'deletedPosts' => (int) ($deleted_posts_result['deletedPosts'] ?? 0),
			'skippedProtectedDeletions' => (int) ($deleted_result['skippedProtectedCount'] ?? 0),
			'skippedProtectedDeletionPaths' => (array) ($deleted_result['skippedProtectedPaths'] ?? []),
			'skippedNonFileDeletions' => (int) ($deleted_result['skippedNonFileCount'] ?? 0),
			'skippedNonFileDeletionPaths' => (array) ($deleted_result['skippedNonFilePaths'] ?? []),
		]);
		synchy_apply_site_sync_version($site_version);

		$history_user = wp_get_current_user();
		synchy_record_sync_receive_history_entry([
			'sourceUrl' => (string) ($manifest['source']['homeUrl'] ?? $manifest['source']['siteUrl'] ?? ''),
			'updatedBy' => $history_user instanceof WP_User ? (string) $history_user->user_login : '',
			'mode' => $mode,
			'filesSynced' => $files_synced,
			'dbRowsSynced' => $db_rows_synced,
			'deletedFiles' => (int) ($deleted_result['deletedFiles'] ?? 0),
			'deletedPosts' => (int) ($deleted_posts_result['deletedPosts'] ?? 0),
		]);

		synchy_clear_sync_caches();

		return rest_ensure_response([
			'success' => true,
			'mode' => $mode,
			'filesSynced' => $files_synced,
			'dbRowsSynced' => $db_rows_synced,
			'lastSyncTime' => $synced_at,
			'siteVersion' => $site_version,
			'message' => sprintf(
				/* translators: 1: file count, 2: row count, 3: deleted file count, 4: deleted post count */
				__('Synced %1$d files, %2$d DB rows, %3$d deleted files, and %4$d deleted posts on the destination site.', 'synchy'),
				$files_synced,
				$db_rows_synced,
				(int) ($deleted_result['deletedFiles'] ?? 0),
				(int) ($deleted_posts_result['deletedPosts'] ?? 0)
			) . $skipped_deletions_note,
			'deletedFiles' => (int) ($deleted_result['deletedFiles'] ?? 0),
			'deletedDirs' => (int) ($deleted_result['deletedDirs'] ?? 0),
			'deletedPosts' => (int) ($deleted_posts_result['deletedPosts'] ?? 0),
			'skippedProtectedDeletions' => (int) ($deleted_result['skippedProtectedCount'] ?? 0),
			'skippedProtectedDeletionPaths' => (array) ($deleted_result['skippedProtectedPaths'] ?? []),
			'skippedNonFileDeletions' => (int) ($deleted_result['skippedNonFileCount'] ?? 0),
			'skippedNonFileDeletionPaths' => (array) ($deleted_result['skippedNonFilePaths'] ?? []),
			'navMenuRepair' => $nav_menu_repair,
			'customerFileHealth' => $customer_file_health,
		]);
	} finally {
		if ($meta_root !== '' && is_dir($meta_root)) {
			synchy_rrmdir($meta_root);
		}

		if (is_string($temp_dir) && $temp_dir !== '' && is_dir($temp_dir)) {
			synchy_rrmdir($temp_dir);
		}
	}
}

function synchy_format_sync_duration(float $seconds): string
{
	$seconds = max(0.01, $seconds);

	return number_format($seconds, 2) . 's';
}

function synchy_preview_sync_changes(array $raw_options)
{
	$options = synchy_sanitize_site_sync_options($raw_options);
	$validation = synchy_validate_site_sync_options($options);
	$force_full = synchy_should_force_full_sync($_POST);

	if (is_wp_error($validation)) {
		return $validation;
	}

	$preview = synchy_build_sync_package($options, true, [], $force_full);

	if (is_wp_error($preview)) {
		return $preview;
	}

	$result = (array) ($preview['preview'] ?? []);
	$last_status = synchy_get_sync_status();
	$result['lastStatus'] = $last_status;
	$has_pending_changes = (int) ($result['filesCount'] ?? 0) > 0 || (int) ($result['dbRows'] ?? 0) > 0;
	synchy_set_sync_status(array_merge(
		$last_status,
		[
			'status' => $has_pending_changes ? 'pending' : 'idle',
			'message' => $has_pending_changes
				? __('Preview found changes waiting to be pushed.', 'synchy')
				: __('No file or database changes were detected for Sync.', 'synchy'),
			'at' => gmdate('c'),
		]
	));

	return $result;
}

function synchy_run_sync_changes(array $raw_options)
{
	$options = synchy_sanitize_site_sync_options($raw_options);
	$selection = synchy_get_sync_preview_selection($_POST);
	// Trust the client's "full sync" request, but also force a full baseline
	// whenever any currently-selected scope has never been synced for this
	// destination profile. This makes a fresh destination profile (e.g. a
	// newly added second site) always get a genuine first baseline instead
	// of a partial delta, even if the browser's preview/button state didn't
	// classify the run as "full".
	$force_full = synchy_should_force_full_sync($_POST) || !empty(synchy_get_sync_scope_status($options)['hasPendingBaseline']);
	$validation = synchy_validate_site_sync_options($options);

	if (is_wp_error($validation)) {
		synchy_set_sync_status([
			'status' => 'error',
			'message' => $validation->get_error_message(),
			'at' => gmdate('c'),
		]);

		return $validation;
	}

	if (synchy_has_selected_database_sync_scope($options) && !synchy_has_explicit_database_sync_confirmation($_POST)) {
		$error = new WP_Error('synchy_sync_db_confirmation_required', __('Database Sync is disabled by default for live destinations. Confirm the database warning before running Sync.', 'synchy'));
		synchy_set_sync_status([
			'status' => 'error',
			'message' => $error->get_error_message(),
			'at' => gmdate('c'),
		]);

		return $error;
	}

	$version_check = synchy_validate_sync_version_compatibility($options);

	if (is_wp_error($version_check)) {
		synchy_set_sync_status([
			'status' => 'error',
			'message' => $version_check->get_error_message(),
			'at' => gmdate('c'),
			'siteVersion' => synchy_get_site_sync_version(),
		]);

		return $version_check;
	}

	$started = microtime(true);

	if ($force_full) {
		$payload = synchy_prepare_sync_payload($options, $selection, true);

		if (is_wp_error($payload)) {
			synchy_set_sync_status([
				'status' => 'error',
				'message' => $payload->get_error_message(),
				'at' => gmdate('c'),
			]);

			return $payload;
		}

		$job = synchy_build_full_sync_job($options, $payload);

		if (is_wp_error($job)) {
			synchy_set_sync_status([
				'status' => 'error',
				'message' => $job->get_error_message(),
				'at' => gmdate('c'),
			]);

			return $job;
		}

		$job['sync_time_base'] = (int) ($payload['summary']['syncedAt'] ?? time());
		$job = synchy_update_sync_job($job);
		$status = [
			'status' => 'running',
			'mode' => 'baseline',
			'filesSynced' => (int) ($job['files_count'] ?? 0),
			'dbRowsSynced' => (int) ($job['db_rows'] ?? 0),
			'durationSeconds' => 0,
			'destinationUrl' => (string) ($options['destination_url'] ?? ''),
			'selectedScopeLabels' => (array) ($job['selected_scope_labels'] ?? []),
			'at' => gmdate('c'),
			'message' => sprintf(
				__('Full Sync is running: %1$d files, %2$d DB rows, %3$d batches planned.', 'synchy'),
				(int) ($job['files_count'] ?? 0),
				(int) ($job['db_rows'] ?? 0),
				(int) ($job['total_batches'] ?? 0)
			),
			'lastSyncTime' => synchy_get_sync_last_time(),
		];
		synchy_set_sync_status($status);
		$job = synchy_schedule_full_sync_worker($job, 0);
		synchy_trigger_full_sync_worker_async((string) ($job['worker_token'] ?? ''));

		return $status;
	}

	$job = synchy_start_sync_job($options);
	$package = synchy_build_sync_package($options, false, $selection, $force_full);

	if (is_wp_error($package)) {
		synchy_mark_sync_job_error($job, $package->get_error_message());
		synchy_set_sync_status([
			'status' => 'error',
			'message' => $package->get_error_message(),
			'at' => gmdate('c'),
		]);

		return $package;
	}

	$summary = (array) ($package['preview'] ?? []);
	$job['files_count'] = (int) ($summary['filesCount'] ?? 0);
	$job['db_rows'] = (int) ($summary['dbRows'] ?? 0);
	$job['selected_scope_labels'] = (array) ($summary['selectedScopeLabels'] ?? []);

	if (!empty($package['no_changes'])) {
		$job['status'] = 'complete';
		$job['phase'] = 'complete';
		$job['progress'] = 100;
		$job['message'] = __('No Sync changes were detected for the selected scopes.', 'synchy');
		synchy_update_sync_job($job);

		$status = [
			'status' => 'idle',
			'mode' => (string) ($summary['mode'] ?? 'delta'),
			'filesSynced' => 0,
			'dbRowsSynced' => 0,
			'durationSeconds' => 0,
			'destinationUrl' => (string) ($options['destination_url'] ?? ''),
			'selectedScopeLabels' => (array) ($summary['selectedScopeLabels'] ?? []),
			'at' => gmdate('c'),
			'message' => __('No changes detected since the last successful Sync.', 'synchy'),
			'lastSyncTime' => synchy_get_sync_last_time(),
			'siteVersion' => synchy_get_site_sync_version(),
		];

		synchy_set_sync_status($status);

		return $status;
	}

	$temp_dir = (string) ($package['temp_dir'] ?? '');
	$job['phase'] = 'sending_package';
	$job['progress'] = 60;
	$job['message'] = sprintf(
		/* translators: 1: file count, 2: db row count */
		__('Sending %1$d files and %2$d DB rows to the destination site.', 'synchy'),
		(int) ($summary['filesCount'] ?? 0),
		(int) ($summary['dbRows'] ?? 0)
	);
	synchy_update_sync_job($job);

	$job['phase'] = 'applying_destination';
	$job['progress'] = 82;
	$job['message'] = __('Waiting for the destination site to apply the incoming Sync package.', 'synchy');
	synchy_update_sync_job($job);
	$remote = synchy_sync_remote_request(
		$options,
		max(0, (int) ($summary['syncedAt'] ?? $package['manifest']['syncedAt'] ?? 0)),
		(string) ($package['zip_path'] ?? '')
	);

	if ($temp_dir !== '' && is_dir($temp_dir)) {
		synchy_rrmdir($temp_dir);
	}

	if (is_wp_error($remote)) {
		synchy_mark_sync_job_error($job, $remote->get_error_message());
		$status = [
			'status' => 'error',
			'mode' => (string) ($summary['mode'] ?? 'delta'),
			'filesSynced' => (int) ($summary['filesCount'] ?? 0),
			'dbRowsSynced' => (int) ($summary['dbRows'] ?? 0),
			'durationSeconds' => round(microtime(true) - $started, 2),
			'destinationUrl' => (string) ($options['destination_url'] ?? ''),
			'selectedScopeLabels' => (array) ($summary['selectedScopeLabels'] ?? []),
			'at' => gmdate('c'),
			'message' => $remote->get_error_message(),
			'lastSyncTime' => synchy_get_sync_last_time(),
		];

		synchy_set_sync_status($status);

		return $remote;
	}

	$next_state = isset($package['next_state']) && is_array($package['next_state']) ? $package['next_state'] : [];
	$job['phase'] = 'finalizing';
	$job['progress'] = 95;
	$job['message'] = __('Saving the new Sync baseline and final run summary.', 'synchy');
	synchy_update_sync_job($job);
	$next_state['last_result'] = [
		'mode' => (string) ($summary['mode'] ?? 'delta'),
		'filesSynced' => (int) ($summary['filesCount'] ?? 0),
		'dbRowsSynced' => (int) ($summary['dbRows'] ?? 0),
		'at' => gmdate('c'),
	];

	$state_written = synchy_write_sync_state($next_state);
	$sync_time = max(0, (int) ($next_state['last_sync_time'] ?? time()));
	$site_version = isset($next_state['site_version']) && is_array($next_state['site_version'])
		? synchy_normalize_site_sync_version($next_state['site_version'])
		: synchy_get_site_sync_version();
	synchy_set_sync_last_time($sync_time);

	$duration = round(microtime(true) - $started, 2);
	$job['status'] = 'complete';
	$job['phase'] = 'complete';
	$job['progress'] = 100;
	$job['message'] = sprintf(
		/* translators: 1: file count, 2: db row count, 3: duration */
		__('Sync finished: %1$d files and %2$d DB rows in %3$s.', 'synchy'),
		(int) ($summary['filesCount'] ?? 0),
		(int) ($summary['dbRows'] ?? 0),
		synchy_format_sync_duration($duration)
	);
	synchy_update_sync_job($job);
	$status = [
		'status' => 'success',
		'mode' => (string) ($summary['mode'] ?? 'delta'),
		'filesSynced' => (int) ($summary['filesCount'] ?? 0),
		'dbRowsSynced' => (int) ($summary['dbRows'] ?? 0),
		'durationSeconds' => $duration,
		'destinationUrl' => (string) ($options['destination_url'] ?? ''),
		'selectedScopeLabels' => (array) ($summary['selectedScopeLabels'] ?? []),
		'at' => gmdate('c'),
		'lastSyncTime' => $sync_time,
		'siteVersion' => $site_version,
		'message' => sprintf(
			/* translators: 1: file count, 2: db row count, 3: duration */
			__('Synced %1$d files and %2$d DB rows in %3$s.', 'synchy'),
			(int) ($summary['filesCount'] ?? 0),
			(int) ($summary['dbRows'] ?? 0),
			synchy_format_sync_duration($duration)
		),
		'remote' => $remote,
	];

	if (is_wp_error($state_written)) {
		$status['message'] .= ' ' . __('The live site finished, but Synchy could not update the local sync state file.', 'synchy');
	}

	synchy_set_sync_status($status);
	synchy_apply_site_sync_version($site_version);

	return $status;
}

function synchy_get_remote_push_root_path(): string
{
	$uploads = wp_upload_dir();

	if (!empty($uploads['error']) || empty($uploads['basedir'])) {
		return '';
	}

	return wp_normalize_path(trailingslashit((string) $uploads['basedir']) . 'synchy-site-sync');
}

function synchy_get_manual_import_root_path(): string
{
	$uploads = wp_upload_dir();

	if (!empty($uploads['error']) || empty($uploads['basedir'])) {
		return '';
	}

	return wp_normalize_path(trailingslashit((string) $uploads['basedir']) . 'synchy-import');
}

function synchy_build_import_error(string $code, string $message, string $step, array $completed_steps = []): WP_Error
{
	return new WP_Error(
		$code,
		$message,
		[
			'step' => $step,
			'completedSteps' => array_values(array_unique(array_filter($completed_steps, 'is_string'))),
		]
	);
}

function synchy_get_import_stage_definitions(): array
{
	return [
		'receive_installer' => [
			'label' => __('Receive installer.php', 'synchy'),
			'description' => __('Accept the Synchy installer PHP file from the browser upload first.', 'synchy'),
		],
		'stage_installer' => [
			'label' => __('Stage installer.php', 'synchy'),
			'description' => __('Store installer.php inside wp-content/uploads/synchy-import before root placement.', 'synchy'),
		],
		'place_installer_in_root' => [
			'label' => __('Place installer.php in Root', 'synchy'),
			'description' => __('Write installer.php into the WordPress root so you can verify the placement path first.', 'synchy'),
		],
		'receive_archive' => [
			'label' => __('Receive Package Zip', 'synchy'),
			'description' => __('Accept the optional Synchy zip archive when you are ready to place the full package.', 'synchy'),
		],
		'stage_archive' => [
			'label' => __('Stage Package Zip', 'synchy'),
			'description' => __('Store the archive safely inside wp-content/uploads/synchy-import before root placement.', 'synchy'),
		],
		'place_archive_in_root' => [
			'label' => __('Place Package Zip in Root', 'synchy'),
			'description' => __('Copy the archive into the WordPress root next to installer.php.', 'synchy'),
		],
		'ready' => [
			'label' => __('Ready to Restore', 'synchy'),
			'description' => __('Both installer.php and the package zip are in place and ready for the overwrite restore.', 'synchy'),
		],
	];
}

function synchy_get_import_stage_items(array $result): array
{
	$definitions = synchy_get_import_stage_definitions();
	$status = (string) ($result['status'] ?? '');
	$step = (string) ($result['step'] ?? '');
	$completed_steps = array_values(array_filter((array) ($result['completedSteps'] ?? []), 'is_string'));
	$items = [];

	foreach ($definitions as $key => $definition) {
		$items[$key] = [
			'key' => $key,
			'label' => (string) $definition['label'],
			'description' => (string) $definition['description'],
			'state' => 'pending',
		];
	}

	if ($status === 'ready') {
		foreach ($items as $key => $item) {
			$items[$key]['state'] = 'complete';
		}

		return array_values($items);
	}

	if ($status === 'installer_ready') {
		foreach ($completed_steps as $completed_step) {
			if (isset($items[$completed_step])) {
				$items[$completed_step]['state'] = 'complete';
			}
		}

		return array_values($items);
	}

	if ($status === 'staged_only') {
		foreach ($completed_steps as $completed_step) {
			if (isset($items[$completed_step])) {
				$items[$completed_step]['state'] = 'complete';
			}
		}

		if (isset($items[$step])) {
			$items[$step]['state'] = 'error';
		}

		return array_values($items);
	}

	if ($status === 'error') {
		foreach ($completed_steps as $completed_step) {
			if (isset($items[$completed_step])) {
				$items[$completed_step]['state'] = 'complete';
			}
		}

		if (isset($items[$step])) {
			$items[$step]['state'] = 'error';
		} else {
			$items['receive_installer']['state'] = 'error';
		}

		return array_values($items);
	}

	return array_values($items);
}

function synchy_validate_manual_import_upload(array $file, string $expected_extension)
{
	$error = (int) ($file['error'] ?? UPLOAD_ERR_NO_FILE);

	if ($error !== UPLOAD_ERR_OK) {
		$message = match ($error) {
			UPLOAD_ERR_NO_FILE => sprintf(
				/* translators: %s: expected file extension */
				__('Select the .%s file before continuing.', 'synchy'),
				$expected_extension
			),
			UPLOAD_ERR_INI_SIZE, UPLOAD_ERR_FORM_SIZE => sprintf(
				/* translators: %s: expected file extension */
				__('The uploaded .%s file exceeds the server upload limit.', 'synchy'),
				$expected_extension
			),
			UPLOAD_ERR_PARTIAL => sprintf(
				/* translators: %s: expected file extension */
				__('The uploaded .%s file was only partially received. Upload it again.', 'synchy'),
				$expected_extension
			),
			default => __('Synchy could not read one of the uploaded import files.', 'synchy'),
		};

		return synchy_build_import_error('synchy_import_upload_error', $message, $expected_extension === 'php' ? 'receive_installer' : 'receive_archive');
	}

	$tmp_name = isset($file['tmp_name']) ? (string) $file['tmp_name'] : '';
	$name = sanitize_file_name((string) ($file['name'] ?? ''));

	if ($tmp_name === '' || !is_uploaded_file($tmp_name) || $name === '') {
		return synchy_build_import_error('synchy_import_upload_missing', __('Synchy could not validate the uploaded import file.', 'synchy'), $expected_extension === 'php' ? 'receive_installer' : 'receive_archive');
	}

	if (strtolower((string) pathinfo($name, PATHINFO_EXTENSION)) !== strtolower($expected_extension)) {
		return synchy_build_import_error(
			'synchy_import_upload_extension',
			sprintf(
				/* translators: %s: expected file extension */
				__('Upload a valid .%s file for this import field.', 'synchy'),
				$expected_extension
			),
			$expected_extension === 'php' ? 'receive_installer' : 'receive_archive'
		);
	}

	return [
		'tmp_name' => $tmp_name,
		'name' => $name,
	];
}

function synchy_stage_manual_import_upload(array $file, string $destination_path)
{
	$directory = dirname($destination_path);

	if (!wp_mkdir_p($directory)) {
		$step = basename($destination_path) === 'installer.php' ? 'stage_installer' : 'stage_archive';

		return synchy_build_import_error('synchy_import_stage_dir_failed', __('Synchy could not create the manual import staging folder.', 'synchy'), $step);
	}

	if (!move_uploaded_file((string) $file['tmp_name'], $destination_path)) {
		$step = basename($destination_path) === 'installer.php' ? 'stage_installer' : 'stage_archive';

		return synchy_build_import_error('synchy_import_stage_move_failed', __('Synchy could not move the uploaded import file into the staging folder.', 'synchy'), $step);
	}

	return [
		'path' => wp_normalize_path($destination_path),
		'filename' => basename($destination_path),
		'bytes' => (int) filesize($destination_path),
	];
}

function synchy_handle_manual_import_upload()
{
	$root = synchy_get_manual_import_root_path();
	$completed_steps = [];

	if ($root === '') {
		return synchy_build_import_error('synchy_import_root_missing', __('Synchy could not resolve the import staging folder inside uploads.', 'synchy'), 'stage_installer');
	}

	$installer_file = $_FILES['synchy_import_installer'] ?? null;
	$archive_file = $_FILES['synchy_import_archive'] ?? null;

	if (!is_array($installer_file)) {
		return synchy_build_import_error('synchy_import_files_missing', __('Upload installer.php before continuing.', 'synchy'), 'receive_installer');
	}

	$validated_installer = synchy_validate_manual_import_upload($installer_file, 'php');

	if (is_wp_error($validated_installer)) {
		return $validated_installer;
	}

	$completed_steps[] = 'receive_installer';
	$validated_archive = null;
	$archive_provided = is_array($archive_file) && (int) ($archive_file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE;

	$session_id = wp_generate_uuid4();
	$session_dir = wp_normalize_path(trailingslashit($root) . $session_id);
	$installer_destination = wp_normalize_path(trailingslashit($session_dir) . 'installer.php');
	$archive_destination = '';

	$staged_installer = synchy_stage_manual_import_upload($validated_installer, $installer_destination);

	if (is_wp_error($staged_installer)) {
		$error_data = $staged_installer->get_error_data();

		return synchy_build_import_error(
			$staged_installer->get_error_code(),
			$staged_installer->get_error_message(),
			(string) (is_array($error_data) ? ($error_data['step'] ?? 'stage_installer') : 'stage_installer'),
			$completed_steps
		);
	}

	$completed_steps[] = 'stage_installer';
	$session = [
		'session_id' => $session_id,
		'directory' => $session_dir,
		'artifacts' => [
			'installer' => [
				'path' => (string) $staged_installer['path'],
				'filename' => (string) $staged_installer['filename'],
			],
		],
	];

	$deploy = synchy_deploy_manual_import_package_to_root($session, $completed_steps);

	if (is_wp_error($deploy)) {
		return $deploy;
	}

	$completed_steps = array_values(array_unique(array_merge($completed_steps, (array) ($deploy['completedSteps'] ?? []))));

	$staged_archive = null;

	if ($archive_provided) {
		$validated_archive = synchy_validate_manual_import_upload($archive_file, 'zip');

		if (is_wp_error($validated_archive)) {
			$error_data = $validated_archive->get_error_data();

			return synchy_build_import_error(
				$validated_archive->get_error_code(),
				$validated_archive->get_error_message(),
				(string) (is_array($error_data) ? ($error_data['step'] ?? 'receive_archive') : 'receive_archive'),
				$completed_steps
			);
		}

		$completed_steps[] = 'receive_archive';
		$archive_destination = wp_normalize_path(trailingslashit($session_dir) . (string) $validated_archive['name']);
		$staged_archive = synchy_stage_manual_import_upload($validated_archive, $archive_destination);

		if (is_wp_error($staged_archive)) {
			$error_data = $staged_archive->get_error_data();

			return synchy_build_import_error(
				$staged_archive->get_error_code(),
				$staged_archive->get_error_message(),
				(string) (is_array($error_data) ? ($error_data['step'] ?? 'stage_archive') : 'stage_archive'),
				$completed_steps
			);
		}

		$completed_steps[] = 'stage_archive';
		$session['artifacts']['archive'] = [
			'path' => (string) $staged_archive['path'],
			'filename' => (string) $staged_archive['filename'],
		];

		$archive_deploy = synchy_deploy_manual_import_archive_to_root($session, $completed_steps);

		if (is_wp_error($archive_deploy)) {
			return $archive_deploy;
		}

		$deploy = array_merge($deploy, $archive_deploy);
		$completed_steps = array_values(array_unique(array_merge($completed_steps, (array) ($archive_deploy['completedSteps'] ?? []))));
	}

	$deploy['sessionId'] = $session_id;
	$deploy['stagingPath'] = $session_dir;
	$deploy['stagedArchivePath'] = $staged_archive !== null ? (string) $staged_archive['path'] : '';
	$deploy['stagedInstallerPath'] = (string) $staged_installer['path'];
	$deploy['archiveFilename'] = $staged_archive !== null ? (string) $staged_archive['filename'] : '';
	$deploy['installerFilename'] = (string) $staged_installer['filename'];
	$deploy['archiveProvided'] = $archive_provided;
	$deploy['completedSteps'] = $completed_steps;

	if (empty($deploy['step'])) {
		$deploy['step'] = match ((string) ($deploy['status'] ?? '')) {
			'ready' => 'ready',
			'installer_ready' => 'place_installer_in_root',
			'staged_only' => 'place_installer_in_root',
			default => 'place_installer_in_root',
		};
	}

	return $deploy;
}

function synchy_render_import_column(): void
{
	$result = synchy_get_import_result();
	$stages = synchy_get_import_stage_items($result);
	$root_path = synchy_get_site_root_path();
	$root_writable = is_dir($root_path) && is_writable($root_path);
	$staging_root = synchy_get_manual_import_root_path();
	$staging_available = $staging_root !== '' && (is_dir($staging_root) || wp_mkdir_p($staging_root));
	$upload_limit = size_format((int) wp_max_upload_size(), 2);
	$status = (string) ($result['status'] ?? '');
	$badge = __('Awaiting installer.php', 'synchy');
	$message = __('Upload installer.php first to verify where Synchy places it. Add the matching package zip when you are ready to place the full restore package.', 'synchy');

	if ($status === 'ready') {
		$badge = __('Root ready', 'synchy');
		$message = (string) ($result['message'] ?? __('Synchy placed installer.php and the package zip into the WordPress root.', 'synchy'));
	} elseif ($status === 'installer_ready') {
		$badge = __('Installer ready', 'synchy');
		$message = (string) ($result['message'] ?? __('Synchy placed installer.php into the WordPress root. Add the package zip next when you are ready.', 'synchy'));
	} elseif ($status === 'staged_only') {
		$badge = __('Staged only', 'synchy');
		$message = (string) ($result['message'] ?? __('Synchy uploaded the selected files, but you still need to move them into the WordPress root manually.', 'synchy'));
	} elseif ($status === 'error') {
		$badge = __('Error', 'synchy');
		$message = (string) ($result['message'] ?? __('Synchy could not process the uploaded import files.', 'synchy'));
	}
	?>
	<div class="synchy-split-column synchy-split-column--import">
		<div class="synchy-split-column__header">
			<div>
				<p class="synchy-eyebrow"><?php esc_html_e('Destination Restore Setup', 'synchy'); ?></p>
				<h2><?php esc_html_e('Import', 'synchy'); ?></h2>
			</div>
			<div class="synchy-status">
				<span class="synchy-status__dot" aria-hidden="true"></span>
				<?php echo esc_html($root_writable ? __('Root writable', 'synchy') : __('Staging only', 'synchy')); ?>
			</div>
		</div>

		<div class="synchy-action-row">
			<button type="submit" form="synchy-import-form" class="button button-primary button-large"><?php esc_html_e('Place Selected Files', 'synchy'); ?></button>
		</div>

		<form id="synchy-import-form" method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" enctype="multipart/form-data" class="synchy-form">
			<?php wp_nonce_field('synchy_stage_import_package'); ?>
			<input type="hidden" name="action" value="synchy_stage_import_package" />

			<div class="synchy-panel synchy-panel--muted">
				<h2><?php esc_html_e('Upload Package Files', 'synchy'); ?></h2>
				<div class="synchy-field synchy-field-label-row">
					<label class="synchy-label" for="synchy-import-installer"><?php esc_html_e('installer.php (Required)', 'synchy'); ?></label>
					<input id="synchy-import-installer" type="file" name="synchy_import_installer" accept=".php,application/x-httpd-php,text/x-php" required />
				</div>

				<div class="synchy-field synchy-field-label-row">
					<label class="synchy-label" for="synchy-import-archive"><?php esc_html_e('Package Zip (Optional)', 'synchy'); ?></label>
					<input id="synchy-import-archive" type="file" name="synchy_import_archive" accept=".zip,application/zip" />
				</div>

				<div class="synchy-export-meta synchy-export-meta--wide synchy-export-meta--row">
					<div>
						<span class="synchy-export-meta__label"><?php esc_html_e('WordPress Root', 'synchy'); ?></span>
						<strong class="synchy-text-break"><?php echo esc_html($root_path); ?></strong>
					</div>
					<div>
						<span class="synchy-export-meta__label"><?php esc_html_e('Root Access', 'synchy'); ?></span>
						<strong><?php echo esc_html($root_writable ? __('Writable', 'synchy') : __('Not writable', 'synchy')); ?></strong>
					</div>
					<div>
						<span class="synchy-export-meta__label"><?php esc_html_e('Upload Limit', 'synchy'); ?></span>
						<strong><?php echo esc_html($upload_limit); ?></strong>
					</div>
					<div>
						<span class="synchy-export-meta__label"><?php esc_html_e('Import Staging Folder', 'synchy'); ?></span>
						<strong class="synchy-text-break"><?php echo esc_html($staging_available ? $staging_root : __('Unavailable', 'synchy')); ?></strong>
					</div>
				</div>

				<?php if ($status !== '') : ?>
					<div class="synchy-stage-status synchy-stage-status--compact">
						<p class="synchy-stage-status__label"><?php esc_html_e('Import Stage Status', 'synchy'); ?></p>
						<div class="synchy-export-stages synchy-export-stages--inline">
							<?php foreach ($stages as $stage) : ?>
								<div class="synchy-export-stage is-<?php echo esc_attr((string) $stage['state']); ?>">
									<span class="synchy-export-stage__indicator" aria-hidden="true"></span>
									<div class="synchy-export-stage__content">
										<strong><?php echo esc_html((string) $stage['label']); ?></strong>
										<span><?php echo esc_html((string) $stage['description']); ?></span>
									</div>
								</div>
							<?php endforeach; ?>
						</div>
					</div>
				<?php endif; ?>
			</div>
		</form>

		<div class="synchy-panel synchy-panel--wide">
			<div class="synchy-stack synchy-stack--compact">
				<div class="synchy-stack__split">
					<h2><?php esc_html_e('Latest Import Result', 'synchy'); ?></h2>
					<span class="synchy-badge"><?php echo esc_html($badge); ?></span>
				</div>
				<p class="synchy-field-note"><?php echo esc_html($message); ?></p>
				<div class="synchy-export-meta synchy-export-meta--wide synchy-export-meta--row">
					<div>
						<span class="synchy-export-meta__label"><?php esc_html_e('Root Deploy Status', 'synchy'); ?></span>
						<strong><?php echo esc_html($status !== '' ? $status : __('Waiting for upload', 'synchy')); ?></strong>
					</div>
					<div>
						<span class="synchy-export-meta__label"><?php esc_html_e('Session', 'synchy'); ?></span>
						<strong class="synchy-text-break"><?php echo esc_html((string) ($result['sessionId'] ?? __('Not created yet', 'synchy'))); ?></strong>
					</div>
					<div>
						<span class="synchy-export-meta__label"><?php esc_html_e('Root Archive Path', 'synchy'); ?></span>
						<strong class="synchy-text-break"><?php echo esc_html((string) ($result['archivePath'] ?? __('No zip placed yet', 'synchy'))); ?></strong>
					</div>
					<div>
						<span class="synchy-export-meta__label"><?php esc_html_e('Root Installer Path', 'synchy'); ?></span>
						<strong class="synchy-text-break"><?php echo esc_html((string) ($result['installerPath'] ?? __('Not placed yet', 'synchy'))); ?></strong>
					</div>
					<div>
						<span class="synchy-export-meta__label"><?php esc_html_e('Staging Folder', 'synchy'); ?></span>
						<strong class="synchy-text-break"><?php echo esc_html((string) ($result['stagingPath'] ?? __('No upload staged yet', 'synchy'))); ?></strong>
					</div>
					<div>
						<span class="synchy-export-meta__label"><?php esc_html_e('Installer URL', 'synchy'); ?></span>
						<strong class="synchy-text-break">
							<?php if (!empty($result['installerUrl'])) : ?>
								<a href="<?php echo esc_url((string) $result['installerUrl']); ?>" target="_blank" rel="noreferrer noopener"><?php echo esc_html((string) $result['installerUrl']); ?></a>
							<?php else : ?>
								<?php esc_html_e('Available after root placement succeeds', 'synchy'); ?>
							<?php endif; ?>
						</strong>
					</div>
					<div>
						<span class="synchy-export-meta__label"><?php esc_html_e('Staged installer.php', 'synchy'); ?></span>
						<strong class="synchy-text-break"><?php echo esc_html((string) ($result['stagedInstallerPath'] ?? __('Not staged yet', 'synchy'))); ?></strong>
					</div>
					<div>
						<span class="synchy-export-meta__label"><?php esc_html_e('Staged Zip Path', 'synchy'); ?></span>
						<strong class="synchy-text-break"><?php echo esc_html((string) ($result['stagedArchivePath'] ?? __('No zip staged yet', 'synchy'))); ?></strong>
					</div>
				</div>
			</div>
		</div>
	</div>
	<?php
}

function synchy_get_site_root_path(): string
{
	return wp_normalize_path(untrailingslashit(ABSPATH));
}

function synchy_get_remote_push_root_archive_path(string $filename): string
{
	$filename = sanitize_file_name($filename);

	if ($filename === '') {
		$filename = 'site.zip';
	}

	return wp_normalize_path(trailingslashit(synchy_get_site_root_path()) . $filename);
}

function synchy_get_remote_push_root_installer_path(): string
{
	return wp_normalize_path(trailingslashit(synchy_get_site_root_path()) . 'installer.php');
}

function synchy_render_root_installer(string $installer_source)
{
	$installer_contents = file_get_contents($installer_source);

	if ($installer_contents === false) {
		return new WP_Error(
			'synchy_import_read_installer_failed',
			__('Synchy could not read installer.php before placing it in the WordPress root.', 'synchy'),
			['step' => 'place_installer_in_root']
		);
	}

	$access_token = wp_generate_password(32, false, false);
	// Only the first match, the constant: installers from before 1.0.170 compare against the same
	// placeholder further down, and replacing that too would switch the check off.
	$tokenized_installer = (string) preg_replace('/__SYNCHY_ACCESS_TOKEN__/', $access_token, $installer_contents, 1, $token_count);

	if ($token_count !== 1) {
		return new WP_Error(
			'synchy_import_lock_installer_failed',
			__('This installer.php cannot be locked with an access token. Export the package again and retry.', 'synchy'),
			['step' => 'place_installer_in_root']
		);
	}

	return [
		'accessToken' => $access_token,
		'contents' => $tokenized_installer,
	];
}

/**
 * Serve a file for download without buffering it in memory. A plain readfile()
 * of a 260 MB export archive dies on shared hosting (output buffering / gzip /
 * memory limit / max_execution_time). Streams in 512 KB chunks with every buffer
 * layer disabled, honours a Range header so an interrupted download can resume,
 * and never returns.
 */
function synchy_stream_download(string $path, string $filename, string $mime): void
{
	$path = wp_normalize_path($path);

	if (!is_file($path) || !is_readable($path)) {
		status_header(404);
		wp_die(esc_html(sprintf(__('File not found on disk: %s', 'synchy'), $path)));
	}

	$size = (int) filesize($path);

	if (function_exists('apache_setenv')) {
		@apache_setenv('no-gzip', '1');
	}

	@ini_set('zlib.output_compression', 'Off');
	@ini_set('output_buffering', 'Off');
	@ini_set('implicit_flush', '1');

	while (ob_get_level() > 0) {
		@ob_end_clean();
	}

	@set_time_limit(0);

	if (function_exists('ignore_user_abort')) {
		ignore_user_abort(true);
	}

	$start = 0;
	$end = $size - 1;
	$status = 200;
	$range = isset($_SERVER['HTTP_RANGE']) ? (string) $_SERVER['HTTP_RANGE'] : '';

	if ($range !== '' && preg_match('/bytes=(\d*)-(\d*)/i', $range, $m)) {
		if ($m[1] !== '') {
			$start = (int) $m[1];
		}

		if ($m[2] !== '') {
			$end = (int) $m[2];
		}

		if ($start > $end || $start >= $size) {
			status_header(416);
			header('Content-Range: bytes */' . $size);
			exit;
		}

		$end = min($end, $size - 1);
		$status = 206;
	}

	$length = $end - $start + 1;

	nocache_headers();
	status_header($status);
	header('Content-Type: ' . $mime);
	header('Content-Disposition: attachment; filename="' . str_replace('"', '', $filename) . '"');
	header('Accept-Ranges: bytes');
	header('Content-Length: ' . $length);

	if ($status === 206) {
		header('Content-Range: bytes ' . $start . '-' . $end . '/' . $size);
	}

	$handle = fopen($path, 'rb');

	if ($handle === false) {
		exit;
	}

	if ($start > 0) {
		fseek($handle, $start);
	}

	$remaining = $length;

	while ($remaining > 0 && !feof($handle) && connection_status() === CONNECTION_NORMAL) {
		$buffer = fread($handle, (int) min(524288, $remaining));

		if ($buffer === false) {
			break;
		}

		echo $buffer;
		flush();
		$remaining -= strlen($buffer);
	}

	fclose($handle);
	exit;
}

function synchy_place_installer_in_root(string $installer_source, array $completed_steps = [])
{
	$root_path = synchy_get_site_root_path();

	if ($installer_source === '' || !is_readable($installer_source)) {
		return synchy_build_import_error(
			'synchy_import_missing_installer',
			__('Synchy could not find installer.php in the import staging folder.', 'synchy'),
			'place_installer_in_root',
			$completed_steps
		);
	}

	if (!is_dir($root_path) || !is_writable($root_path)) {
		return synchy_build_import_error(
			'synchy_import_root_not_writable',
			__('Synchy staged installer.php, but the WordPress root is not writable for root placement.', 'synchy'),
			'place_installer_in_root',
			$completed_steps
		);
	}

	$rendered = synchy_render_root_installer($installer_source);

	if (is_wp_error($rendered)) {
		return synchy_build_import_error(
			$rendered->get_error_code(),
			$rendered->get_error_message(),
			'place_installer_in_root',
			$completed_steps
		);
	}

	$installer_target = synchy_get_remote_push_root_installer_path();

	if (file_put_contents($installer_target, (string) $rendered['contents']) === false) {
		return synchy_build_import_error(
			'synchy_import_root_write_failed',
			__('Synchy staged installer.php, but it could not write installer.php into the WordPress root.', 'synchy'),
			'place_installer_in_root',
			$completed_steps
		);
	}

	$completed_steps[] = 'place_installer_in_root';

	return [
		'status' => 'installer_ready',
		'message' => __('Synchy staged installer.php and copied it into the destination WordPress root. Verify the location before uploading the package zip.', 'synchy'),
		'rootPath' => $root_path,
		'installerPath' => $installer_target,
		'installerUrl' => add_query_arg('token', (string) $rendered['accessToken'], site_url('/installer.php')),
		'step' => 'place_installer_in_root',
		'completedSteps' => $completed_steps,
	];
}

function synchy_place_archive_in_root(string $archive_source, string $archive_filename, array $completed_steps = [])
{
	$root_path = synchy_get_site_root_path();

	if ($archive_source === '' || !is_readable($archive_source)) {
		return synchy_build_import_error(
			'synchy_import_missing_archive',
			__('Synchy could not find the staged package zip before root placement.', 'synchy'),
			'place_archive_in_root',
			$completed_steps
		);
	}

	if (!is_dir($root_path) || !is_writable($root_path)) {
		return synchy_build_import_error(
			'synchy_import_root_not_writable',
			__('Synchy staged the package zip, but the WordPress root is not writable for root placement.', 'synchy'),
			'place_archive_in_root',
			$completed_steps
		);
	}

	$archive_target = synchy_get_remote_push_root_archive_path($archive_filename);

	if (@copy($archive_source, $archive_target) === false) {
		return synchy_build_import_error(
			'synchy_import_archive_copy_failed',
			__('Synchy staged the package zip, but it could not copy the archive into the WordPress root.', 'synchy'),
			'place_archive_in_root',
			$completed_steps
		);
	}

	$completed_steps[] = 'place_archive_in_root';

	return [
		'status' => 'ready',
		'message' => __('Synchy placed installer.php and the package zip into the destination WordPress root. Open installer.php to run the manual restore.', 'synchy'),
		'rootPath' => $root_path,
		'archivePath' => $archive_target,
		'archiveUrl' => site_url('/' . basename($archive_target)),
		'step' => 'ready',
		'completedSteps' => $completed_steps,
	];
}

function synchy_deploy_manual_import_package_to_root(array $session, array $completed_steps = [])
{
	$installer_source = wp_normalize_path((string) ($session['artifacts']['installer']['path'] ?? ''));

	return synchy_place_installer_in_root($installer_source, $completed_steps);
}

function synchy_deploy_manual_import_archive_to_root(array $session, array $completed_steps = [])
{
	$archive_source = wp_normalize_path((string) ($session['artifacts']['archive']['path'] ?? ''));
	$archive_filename = sanitize_file_name((string) ($session['artifacts']['archive']['filename'] ?? 'site.zip'));

	return synchy_place_archive_in_root($archive_source, $archive_filename, $completed_steps);
}

function synchy_get_download_url(string $package_id, string $artifact_type): string
{
	return wp_nonce_url(
		admin_url(
			'admin-post.php?action=synchy_download_export&package=' . rawurlencode($package_id) . '&artifact=' . rawurlencode($artifact_type)
		),
		'synchy_download_export_' . $package_id . '_' . $artifact_type
	);
}

/**
 * A normal wp_nonce_url() download link only validates against the session that created it --
 * and the Purge backup step's REST call is authenticated via Application Password, which has no
 * cookie session at all (wp_get_session_token() is empty there), so a nonce generated inside
 * that request would silently fail wp_verify_nonce() the moment the admin's real logged-in
 * browser clicked it. This generates a short-lived, capability-checked token instead, completely
 * independent of which session (or lack of one) created it.
 */
function synchy_get_purge_backup_download_token(string $package_id, string $artifact_type): string
{
	$token = wp_generate_password(32, false, false);
	set_transient(
		'synchy_purge_dl_' . $token,
		['package_id' => $package_id, 'artifact' => $artifact_type],
		HOUR_IN_SECONDS
	);

	return add_query_arg(
		[
			'action' => 'synchy_purge_download',
			'token' => $token,
		],
		admin_url('admin-post.php')
	);
}

function synchy_render_export_history(array $history, string $page_slug): void
{
	?>
	<details class="synchy-quick-link synchy-quick-link--history">
		<summary><?php esc_html_e('Available Export History', 'synchy'); ?></summary>
		<div class="synchy-stack synchy-stack--compact synchy-quick-link__body">
			<div class="synchy-stack__split">
				<p class="synchy-field-note" style="margin:0;">
					<?php esc_html_e('Every export package this site has recorded. Download the bundle, or the individual ZIP / installer / manifest. Delete removes the package files from disk.', 'synchy'); ?>
				</p>
				<span class="synchy-badge">
					<?php
					printf(
						/* translators: %s: number of export packages */
						esc_html(_n('%s package', '%s packages', count($history), 'synchy')),
						esc_html(number_format_i18n(count($history)))
					);
					?>
				</span>
			</div>

			<?php if ($history === []) : ?>
				<p class="synchy-field-note"><?php esc_html_e('No Backup & Restore exports are currently available on this site.', 'synchy'); ?></p>
			<?php else : ?>
				<div class="synchy-history-list">
					<?php foreach ($history as $entry) : ?>
						<?php
						$package_id = (string) ($entry['package_id'] ?? '');
						$package_name = (string) ($entry['package_name'] ?? $package_id);
						$created = !empty($entry['created_at']) ? strtotime((string) $entry['created_at']) : false;
						?>
						<div class="synchy-history-item">
							<div class="synchy-stack synchy-stack--compact">
								<div class="synchy-stack__split">
									<div>
										<h3 class="synchy-history-item__title"><?php echo esc_html($package_name); ?></h3>
										<p class="synchy-field-note"><?php echo esc_html($package_id); ?></p>
									</div>
									<span class="synchy-badge">
										<?php
										echo esc_html(
											$created ? wp_date(get_option('date_format') . ' ' . get_option('time_format'), $created) : __('Unknown', 'synchy')
										);
										?>
									</span>
								</div>

								<div class="synchy-export-meta">
									<div>
										<strong><?php esc_html_e('Save path', 'synchy'); ?></strong>
										<span class="synchy-text-break"><?php echo esc_html((string) ($entry['output_directory'] ?? '')); ?></span>
									</div>
									<div>
										<strong><?php esc_html_e('Included files', 'synchy'); ?></strong>
										<span><?php echo esc_html(number_format_i18n((int) ($entry['file_count'] ?? 0))); ?></span>
									</div>
									<div>
										<strong><?php esc_html_e('Database tables', 'synchy'); ?></strong>
										<span><?php echo esc_html(number_format_i18n((int) ($entry['table_count'] ?? 0))); ?></span>
									</div>
									<div>
										<strong><?php esc_html_e('Archive size', 'synchy'); ?></strong>
										<span><?php echo esc_html(size_format((int) ($entry['archive_size'] ?? 0), 2)); ?></span>
									</div>
								</div>

								<div class="synchy-downloads">
									<?php
									$available = $package_id !== '' && synchy_is_export_record_available($entry);
									$artifacts = is_array($entry['artifacts'] ?? null) ? $entry['artifacts'] : [];
									?>
									<?php if ($available) : ?>
										<a class="button button-primary" href="<?php echo esc_url(synchy_get_download_url($package_id, 'bundle')); ?>">
											<?php esc_html_e('Download Export Bundle', 'synchy'); ?>
										</a>
										<?php foreach (['archive' => __('ZIP', 'synchy'), 'installer' => __('installer.php', 'synchy'), 'manifest' => __('manifest', 'synchy')] as $type => $label) : ?>
											<?php if (synchy_is_export_artifact_readable($artifacts[$type] ?? null)) : ?>
												<a class="button button-secondary" href="<?php echo esc_url(synchy_get_download_url($package_id, $type)); ?>"><?php echo esc_html($label); ?></a>
											<?php endif; ?>
										<?php endforeach; ?>
									<?php else : ?>
										<?php
										$last_seen = '';

										foreach (['archive', 'manifest', 'installer'] as $type) {
											if (!empty($artifacts[$type]['path'])) {
												$last_seen = (string) $artifacts[$type]['path'];
												break;
											}
										}
										?>
										<p class="synchy-field-note" style="margin:0;color:#b45309;">
											<?php esc_html_e('Export files were not found on disk.', 'synchy'); ?>
											<?php if ($last_seen !== '') : ?>
												<br /><span class="synchy-text-break"><?php echo esc_html(sprintf(__('Last known location: %s', 'synchy'), $last_seen)); ?></span>
											<?php endif; ?>
										</p>
									<?php endif; ?>
									<form
										method="post"
										action="<?php echo esc_url(admin_url('admin-post.php')); ?>"
										class="synchy-inline-delete-form"
										onsubmit="return confirm('<?php echo esc_js(__('Delete this Backup & Restore export and remove its files from disk?', 'synchy')); ?>');"
									>
										<input type="hidden" name="action" value="synchy_delete_export" />
										<input type="hidden" name="package" value="<?php echo esc_attr($package_id); ?>" />
										<input type="hidden" name="page" value="<?php echo esc_attr($page_slug); ?>" />
										<?php wp_nonce_field('synchy_delete_export_' . $package_id); ?>
										<button type="submit" class="button button-link-delete">
											<?php esc_html_e('Delete Export', 'synchy'); ?>
										</button>
									</form>
								</div>
							</div>
						</div>
					<?php endforeach; ?>
				</div>
			<?php endif; ?>
		</div>
	</details>
	<?php
}

function synchy_render_ddev_export_instructions(): void
{
	?>
	<details class="synchy-quick-link">
		<summary><?php esc_html_e('Run Export Locally with DDEV', 'synchy'); ?></summary>
		<div class="synchy-stack synchy-stack--compact synchy-quick-link__body">
			<div class="synchy-export-meta synchy-export-meta--wide">
				<div>
					<span class="synchy-export-meta__label"><?php esc_html_e('macOS', 'synchy'); ?></span>
					<strong><code>chmod +x ./create-ddev-site-from-synchy-export.sh && ./create-ddev-site-from-synchy-export.sh</code></strong>
					<span><?php esc_html_e('Creates the DDEV site under $HOME/Projects/sites.', 'synchy'); ?></span>
				</div>
				<div>
					<span class="synchy-export-meta__label"><?php esc_html_e('Linux', 'synchy'); ?></span>
					<strong><code>chmod +x ./create-ddev-site-from-synchy-export.sh && ./create-ddev-site-from-synchy-export.sh</code></strong>
					<span><?php esc_html_e('Creates the DDEV site under $HOME/Projects/sites.', 'synchy'); ?></span>
				</div>
				<div>
					<span class="synchy-export-meta__label"><?php esc_html_e('Windows', 'synchy'); ?></span>
					<strong><code>create-ddev-site-from-synchy-export.bat</code></strong>
					<span><?php esc_html_e('Runs the PowerShell helper and creates the DDEV site under $HOME\\Projects\\sites.', 'synchy'); ?></span>
				</div>
			</div>
		</div>
	</details>
	<?php
}

function synchy_render_cli_restore_instructions(): void
{
	$last_export = synchy_get_last_export();
	$archive = (string) ($last_export['artifacts']['archive']['filename'] ?? '');
	$command = 'wp freesiem restore ' . ($archive !== '' ? $archive : 'package.zip') . ' --new-url=https://new-site.example.com';
	?>
	<details class="synchy-quick-link">
		<summary><?php esc_html_e('Restore from Terminal', 'synchy'); ?></summary>
		<div class="synchy-stack synchy-stack--compact synchy-quick-link__body">
			<input type="text" class="large-text code" readonly onclick="this.select();" aria-label="<?php esc_attr_e('Restore command', 'synchy'); ?>" value="<?php echo esc_attr($command); ?>" />
			<p class="synchy-field-note"><?php esc_html_e('Run in the new site\'s WordPress folder, with Sentinel active. Replaces that site\'s database and files. Keep the zip outside the web folder.', 'synchy'); ?></p>
		</div>
	</details>
	<?php
}

function synchy_render_hostinger_export_instructions(): void
{
	?>
	<details class="synchy-quick-link">
		<summary><?php esc_html_e('Import Export into Hostinger', 'synchy'); ?></summary>
		<div class="synchy-stack synchy-stack--compact synchy-quick-link__body">
			<div class="synchy-export-meta synchy-export-meta--wide">
				<div>
					<span class="synchy-export-meta__label"><?php esc_html_e('1. Back up the destination', 'synchy'); ?></span>
					<strong><?php esc_html_e('Create or download a Hostinger backup first', 'synchy'); ?></strong>
					<span><?php esc_html_e('The restore replaces the selected database and overwrites matching files. Do not delete public_html itself. For a clean replacement, remove its existing contents only after you have a recoverable backup.', 'synchy'); ?></span>
				</div>
				<div>
					<span class="synchy-export-meta__label"><?php esc_html_e('2. Create a MySQL database', 'synchy'); ?></span>
					<strong><?php esc_html_e('Websites → Dashboard → Databases → Management', 'synchy'); ?></strong>
					<span><?php esc_html_e('The database must exist before you run the installer. Create a new, empty database and user for this site. Save the full database name, username, password, and host; Hostinger normally adds an account prefix to the name and username.', 'synchy'); ?></span>
				</div>
				<div>
					<span class="synchy-export-meta__label"><?php esc_html_e('3. Upload exactly two files', 'synchy'); ?></span>
					<strong><?php esc_html_e('Websites → Dashboard → File Manager → public_html', 'synchy'); ?></strong>
					<span><?php esc_html_e('From the bundle extracted on your computer, upload package-name.zip and the matching package-name-installer.php directly into public_html. Keep them together and do not extract the package zip on Hostinger.', 'synchy'); ?></span>
				</div>
				<div>
					<span class="synchy-export-meta__label"><?php esc_html_e('4. Open the installer', 'synchy'); ?></span>
					<strong><code>https://your-domain.com/package-name-installer.php</code></strong>
					<span><?php esc_html_e('Replace the example with your domain and the exact installer filename shown in File Manager. Confirm the final destination URL, including https and whether you use www. You do not need to upload the manifest, README, or DDEV scripts.', 'synchy'); ?></span>
				</div>
				<div>
					<span class="synchy-export-meta__label"><?php esc_html_e('5. Run the restore', 'synchy'); ?></span>
					<strong><?php esc_html_e('Enter the Hostinger database credentials and select Run Restore', 'synchy'); ?></strong>
					<span><?php esc_html_e('Load Databases is optional. The installer drops existing objects from the selected database, imports the package SQL (including its schema), replaces the source URLs, copies the files, and updates wp-config.php.', 'synchy'); ?></span>
				</div>
				<div>
					<span class="synchy-export-meta__label"><?php esc_html_e('6. Verify and clean up', 'synchy'); ?></span>
					<strong><?php esc_html_e('Test the site before removing the restore files', 'synchy'); ?></strong>
					<span><?php esc_html_e('Check the homepage, wp-admin, media, forms, and permalinks. Then use Delete Cleanup Files in the installer to remove the installer, package zip, and temporary restore workspace.', 'synchy'); ?></span>
				</div>
			</div>
			<p class="synchy-field-note">
				<strong><?php esc_html_e('Important:', 'synchy'); ?></strong>
				<?php esc_html_e('Do not extract the package zip manually. Upload it beside its matching installer PHP file, then run the installer. The installer imports the SQL schema and data, performs serialized URL replacement, and connects WordPress to the Hostinger database.', 'synchy'); ?>
			</p>
		</div>
	</details>
	<?php
}

function synchy_render_what_import_does_instructions(): void
{
	?>
	<details class="synchy-quick-link">
		<summary><?php esc_html_e('What Import Does', 'synchy'); ?></summary>
		<div class="synchy-stack synchy-stack--compact synchy-quick-link__body">
			<ul class="synchy-checklist synchy-checklist--detail">
				<li>
					<strong><?php esc_html_e('Uploads installer.php first', 'synchy'); ?></strong>
					<span><?php esc_html_e('Start by placing installer.php so you can verify exactly where Synchy writes it on the destination site.', 'synchy'); ?></span>
				</li>
				<li>
					<strong><?php esc_html_e('Stages selected files safely first', 'synchy'); ?></strong>
					<span><?php esc_html_e('Synchy stores the uploaded installer and optional zip inside wp-content/uploads/synchy-import before any root deployment.', 'synchy'); ?></span>
				</li>
				<li>
					<strong><?php esc_html_e('Places installer.php in the WordPress root before the zip', 'synchy'); ?></strong>
					<span><?php esc_html_e('If the root is writable, Synchy writes installer.php into the site root first, then copies the package zip when you include it.', 'synchy'); ?></span>
				</li>
				<li>
					<strong><?php esc_html_e('Leaves restore execution to installer.php', 'synchy'); ?></strong>
					<span><?php esc_html_e('This screen does not run the restore. Its job is to place the package in the right location so you can launch installer.php.', 'synchy'); ?></span>
				</li>
			</ul>
		</div>
	</details>
	<?php
}

function synchy_get_admin_page_url(string $page_slug): string
{
	return admin_url('admin.php?page=' . rawurlencode($page_slug));
}

function synchy_format_dashboard_timestamp(string $timestamp): string
{
	$timestamp = trim($timestamp);

	if ($timestamp === '') {
		return __('Never', 'synchy');
	}

	$unix = strtotime($timestamp);

	if ($unix === false) {
		return __('Unknown', 'synchy');
	}

	$current = current_time('timestamp');
	$relative = human_time_diff($unix, $current);

	return sprintf(
		/* translators: 1: absolute datetime, 2: relative time */
		__('%1$s (%2$s ago)', 'synchy'),
		wp_date(get_option('date_format') . ' ' . get_option('time_format'), $unix),
		$relative
	);
}

function synchy_get_dashboard_import_summary(array $result): array
{
	$status = (string) ($result['status'] ?? '');

	return match ($status) {
		'ready' => [
			'label' => __('Ready to restore', 'synchy'),
			'detail' => !empty($result['installerUrl'])
				? __('installer.php and the package zip are in place.', 'synchy')
				: __('Package files were placed and are ready for restore.', 'synchy'),
		],
		'installer_ready' => [
			'label' => __('Installer ready', 'synchy'),
			'detail' => __('installer.php is in the root. Add the package zip next.', 'synchy'),
		],
		'staged_only' => [
			'label' => __('Staged only', 'synchy'),
			'detail' => __('Files were staged, but Synchy could not place them in the root automatically.', 'synchy'),
		],
		'error' => [
			'label' => __('Import error', 'synchy'),
			'detail' => (string) ($result['message'] ?? __('Synchy could not stage the import files.', 'synchy')),
		],
		default => [
			'label' => __('No import staged', 'synchy'),
			'detail' => __('Nothing is waiting in the Import workflow right now.', 'synchy'),
		],
	};
}

function synchy_get_dashboard_sync_summary(array $status): array
{
	$state = (string) ($status['status'] ?? '');
	$timestamp = (string) ($status['at'] ?? '');

	if ($state === '') {
		return [
			'label' => __('Never run', 'synchy'),
			'detail' => __('No Sync changes run has completed yet.', 'synchy'),
		];
	}

	$detail = (string) ($status['message'] ?? '');

	if (!empty($status['destinationUrl'])) {
		$detail = trim($detail . ' ' . sprintf(
			/* translators: %s: destination url */
			__('Destination: %s', 'synchy'),
			(string) $status['destinationUrl']
		));
	}

	return [
		'label' => synchy_format_dashboard_timestamp($timestamp),
		'detail' => $detail !== '' ? $detail : ucfirst($state),
	];
}

function synchy_get_dashboard_activity_items(): array
{
	$items = [];
	$export_job = synchy_get_running_export_job();

	if ($export_job !== []) {
		$items[] = [
			'label' => __('Export', 'synchy'),
			'progress' => max(0, min(100, (int) ($export_job['progress'] ?? 0))),
			'message' => (string) ($export_job['message'] ?? __('Export is running.', 'synchy')),
			'url' => synchy_get_admin_page_url('synchy-export'),
		];
	}


	return $items;
}

function synchy_render_dashboard_widget(): void
{
	$export_history = synchy_get_export_history();
	$latest_export = $export_history[0] ?? [];
	$recent_exports = array_slice($export_history, 0, 3);
	$import_result = synchy_get_import_result();
	$import_summary = synchy_get_dashboard_import_summary($import_result);
	$sync_summary = synchy_get_dashboard_sync_summary(synchy_get_sync_status());
	$activity_items = synchy_get_dashboard_activity_items();

	$latest_export_label = $latest_export === []
		? __('No exports yet', 'synchy')
		: synchy_format_dashboard_timestamp((string) ($latest_export['created_at'] ?? ''));

	$latest_export_detail = $latest_export === []
		? __('Create your first Backup & Restore package from Export.', 'synchy')
		: sprintf(
			/* translators: 1: archive size, 2: file count */
			__('%1$s archive, %2$s files.', 'synchy'),
			size_format((int) ($latest_export['archive_size'] ?? 0), 2),
			number_format_i18n((int) ($latest_export['file_count'] ?? 0))
		);
	?>
	<div class="synchy-dashboard-widget">
		<div class="synchy-dashboard-widget__hero">
			<div>
				<p class="synchy-eyebrow"><?php esc_html_e('Backup Workflow', 'synchy'); ?></p>
				<h3><?php esc_html_e('Backup & Restore', 'synchy'); ?></h3>
			</div>
			<span class="synchy-badge"><?php echo esc_html('v' . SYNCHY_VERSION); ?></span>
		</div>

		<div class="synchy-dashboard-widget__summary">
			<div class="synchy-dashboard-widget__stat">
				<span class="synchy-dashboard-widget__label"><?php esc_html_e('Latest Export', 'synchy'); ?></span>
				<strong><?php echo esc_html($latest_export_label); ?></strong>
				<span><?php echo esc_html($latest_export_detail); ?></span>
			</div>
			<div class="synchy-dashboard-widget__stat">
				<span class="synchy-dashboard-widget__label"><?php esc_html_e('Latest Import', 'synchy'); ?></span>
				<strong><?php echo esc_html($import_summary['label']); ?></strong>
				<span><?php echo esc_html($import_summary['detail']); ?></span>
			</div>
			<div class="synchy-dashboard-widget__stat">
				<span class="synchy-dashboard-widget__label"><?php esc_html_e('Last Sync', 'synchy'); ?></span>
				<strong><?php echo esc_html($sync_summary['label']); ?></strong>
				<span><?php echo esc_html($sync_summary['detail']); ?></span>
			</div>
		</div>

		<div class="synchy-dashboard-widget__section">
			<div class="synchy-stack__split">
				<strong><?php esc_html_e('Quick Actions', 'synchy'); ?></strong>
				<a class="button button-primary" href="<?php echo esc_url(synchy_get_admin_page_url('synchy-export')); ?>">
					<?php esc_html_e('Create Export', 'synchy'); ?>
				</a>
			</div>
			<div class="synchy-dashboard-widget__actions">
				<a class="button" href="<?php echo esc_url(synchy_get_admin_page_url('synchy-import')); ?>"><?php esc_html_e('Import', 'synchy'); ?></a>
				<a class="button" href="<?php echo esc_url(synchy_get_admin_page_url('synchy-site-sync')); ?>"><?php esc_html_e('Sync', 'synchy'); ?></a>
				<a class="button" href="<?php echo esc_url(synchy_get_admin_page_url('synchy-settings')); ?>"><?php esc_html_e('About', 'synchy'); ?></a>
			</div>
		</div>

		<div class="synchy-dashboard-widget__section">
			<strong><?php esc_html_e('Current Activity', 'synchy'); ?></strong>
			<?php if ($activity_items === []) : ?>
				<p class="synchy-dashboard-widget__empty"><?php esc_html_e('No Backup & Restore jobs are running right now.', 'synchy'); ?></p>
			<?php else : ?>
				<div class="synchy-dashboard-widget__activities">
					<?php foreach ($activity_items as $activity) : ?>
						<div class="synchy-dashboard-widget__activity">
							<div class="synchy-stack__split">
								<strong><?php echo esc_html((string) $activity['label']); ?></strong>
								<span class="synchy-badge"><?php echo esc_html((int) $activity['progress'] . '%'); ?></span>
							</div>
							<div class="synchy-progress__bar"><span style="width: <?php echo esc_attr((string) ((int) $activity['progress'])); ?>%;"></span></div>
							<p class="synchy-progress__detail"><?php echo esc_html((string) $activity['message']); ?></p>
							<p class="synchy-dashboard-widget__activity-link">
								<a href="<?php echo esc_url((string) $activity['url']); ?>"><?php esc_html_e('Open workflow', 'synchy'); ?></a>
							</p>
						</div>
					<?php endforeach; ?>
				</div>
			<?php endif; ?>
		</div>

		<div class="synchy-dashboard-widget__section">
			<div class="synchy-stack__split">
				<strong><?php esc_html_e('Recent Exports', 'synchy'); ?></strong>
				<a href="<?php echo esc_url(synchy_get_admin_page_url('synchy-export')); ?>"><?php esc_html_e('Open Export', 'synchy'); ?></a>
			</div>
			<?php if ($recent_exports === []) : ?>
				<p class="synchy-dashboard-widget__empty"><?php esc_html_e('No Backup & Restore export packages are available yet.', 'synchy'); ?></p>
			<?php else : ?>
				<ul class="synchy-dashboard-widget__list">
					<?php foreach ($recent_exports as $entry) : ?>
						<?php
						$package_id = (string) ($entry['package_id'] ?? '');
						$package_name = (string) ($entry['package_name'] ?? $package_id);
						?>
						<li class="synchy-dashboard-widget__list-item">
							<div>
								<strong><?php echo esc_html($package_name); ?></strong>
								<span><?php echo esc_html(synchy_format_dashboard_timestamp((string) ($entry['created_at'] ?? ''))); ?></span>
							</div>
							<?php if ($package_id !== '' && synchy_is_export_record_available($entry)) : ?>
								<a class="button button-small" href="<?php echo esc_url(synchy_get_download_url($package_id, 'bundle')); ?>">
									<?php esc_html_e('Bundle', 'synchy'); ?>
								</a>
							<?php endif; ?>
						</li>
					<?php endforeach; ?>
				</ul>
			<?php endif; ?>
		</div>
	</div>
	<?php
}

function synchy_get_browse_root_path(): string
{
	return wp_normalize_path(untrailingslashit(ABSPATH));
}

function synchy_resolve_browse_directory(string $requested_path): string
{
	$root = synchy_get_browse_root_path();
	$requested_path = trim($requested_path);

	if ($requested_path === '' || $requested_path === './') {
		return $root;
	}

	if (synchy_is_absolute_path($requested_path)) {
		$absolute = wp_normalize_path(untrailingslashit($requested_path));

		if (is_dir($absolute) && synchy_is_path_within($absolute, $root)) {
			return $absolute;
		}

		return $root;
	}

	$absolute = wp_normalize_path(untrailingslashit(trailingslashit($root) . ltrim($requested_path, '/')));

	if (is_dir($absolute) && synchy_is_path_within($absolute, $root)) {
		return $absolute;
	}

	return $root;
}

function synchy_get_browse_payload(string $requested_path): array
{
	$root = synchy_get_browse_root_path();
	$current = synchy_resolve_browse_directory($requested_path);
	$relative = synchy_absolute_to_relative($current, $root);
	$display = $relative === '' ? './' : trailingslashit($relative);
	$directories = [];
	$items = scandir($current);

	if (is_array($items)) {
		foreach ($items as $item) {
			if ($item === '.' || $item === '..') {
				continue;
			}

			if (str_starts_with($item, '.')) {
				continue;
			}

			$child = wp_normalize_path($current . '/' . $item);

			if (!is_dir($child)) {
				continue;
			}

			$child_relative = synchy_absolute_to_relative($child, $root);
			$directories[] = [
				'name' => $item,
				'path' => trailingslashit($child_relative),
			];
		}
	}

	usort(
		$directories,
		static fn(array $a, array $b): int => strcasecmp((string) $a['name'], (string) $b['name'])
	);

	$parent = '';

	if ($current !== $root) {
		$parent_path = dirname($current);
		$parent = $parent_path === $root ? './' : trailingslashit(synchy_absolute_to_relative($parent_path, $root));
	}

	return [
		'currentPath' => $display,
		'currentAbsolutePath' => $current,
		'parentPath' => $parent,
		'directories' => $directories,
	];
}

function synchy_render_export_column(
	array $options,
	array $groups,
	array $running_job,
	string $archive_preview,
	string $installer_preview,
	string $manifest_preview,
	string $default_package_name
): void {
	?>
	<div class="synchy-split-column synchy-split-column--export">
		<div class="synchy-split-column__header">
			<div>
				<p class="synchy-eyebrow"><?php esc_html_e('Export Design', 'synchy'); ?></p>
				<h2><?php esc_html_e('Export', 'synchy'); ?></h2>
			</div>
			<div class="synchy-status">
				<span class="synchy-status__dot" aria-hidden="true"></span>
				<?php echo esc_html($running_job === [] ? __('Export ready', 'synchy') : __('Export running', 'synchy')); ?>
			</div>
		</div>

		<div class="synchy-action-row">
			<button type="button" class="button button-primary button-large" data-synchy-run-export><?php esc_html_e('Run Full Export', 'synchy'); ?></button>
		</div>

		<div class="synchy-progress<?php echo $running_job === [] ? ' is-hidden' : ''; ?>" data-synchy-progress>
			<div class="synchy-progress__top">
				<strong data-synchy-progress-phase><?php echo esc_html(synchy_export_phase_label((string) ($running_job['phase'] ?? 'queued'))); ?></strong>
				<span data-synchy-progress-percent><?php echo esc_html((string) (int) ($running_job['progress'] ?? 0)); ?>%</span>
			</div>
			<div class="synchy-progress__bar">
				<span data-synchy-progress-bar style="width: <?php echo esc_attr((string) (int) ($running_job['progress'] ?? 0)); ?>%;"></span>
			</div>
			<p class="synchy-progress__message" data-synchy-progress-message><?php echo esc_html((string) ($running_job['message'] ?? '')); ?></p>
			<p class="synchy-progress__detail" data-synchy-progress-detail>
				<?php
				if ($running_job !== []) {
					printf(
						/* translators: 1: current file count, 2: total file count */
						esc_html__('Files processed: %1$s / %2$s', 'synchy'),
						esc_html(number_format_i18n((int) ($running_job['cursor'] ?? 0))),
						esc_html(number_format_i18n((int) ($running_job['file_count'] ?? 0)))
					);
				}
				?>
			</p>

			<div class="synchy-stage-status synchy-stage-status--compact">
				<p class="synchy-stage-status__label"><?php esc_html_e('Export Stage Status', 'synchy'); ?></p>
				<div class="synchy-export-stages synchy-export-stages--inline" data-synchy-export-stages>
					<?php foreach (synchy_get_export_stage_items($running_job) as $stage) : ?>
						<div class="synchy-export-stage is-<?php echo esc_attr((string) $stage['state']); ?>">
							<span class="synchy-export-stage__indicator" aria-hidden="true"></span>
							<div class="synchy-export-stage__content">
								<strong><?php echo esc_html((string) $stage['label']); ?></strong>
								<span><?php echo esc_html((string) $stage['description']); ?></span>
							</div>
						</div>
					<?php endforeach; ?>
				</div>
			</div>
		</div>

		<div class="synchy-hero-notify synchy-hero-notify--inline">
			<label class="synchy-sync-scope-toggle">
				<input
					type="checkbox"
					form="synchy-export-settings-form"
					name="<?php echo esc_attr(SYNCHY_EXPORT_OPTIONS); ?>[notify_email_enabled]"
					value="1"
					<?php checked(!empty($options['notify_email_enabled'])); ?>
				/>
				<span><?php esc_html_e('Email me when done', 'synchy'); ?></span>
			</label>
			<input
				type="email"
				form="synchy-export-settings-form"
				class="regular-text"
				name="<?php echo esc_attr(SYNCHY_EXPORT_OPTIONS); ?>[notify_email_address]"
				value="<?php echo esc_attr((string) $options['notify_email_address']); ?>"
				placeholder="<?php echo esc_attr((string) get_option('admin_email')); ?>"
			/>
		</div>

		<form id="synchy-export-settings-form" method="post" action="options.php" class="synchy-form" data-synchy-export-form>
			<?php settings_fields('synchy_export'); ?>

			<div class="synchy-panel">
				<div class="synchy-panel__header-row">
					<h2><?php esc_html_e('Export Settings', 'synchy'); ?></h2>
					<button type="submit" class="button button-primary"><?php esc_html_e('Save Export Settings', 'synchy'); ?></button>
				</div>

				<h3><?php esc_html_e('Exclude Filters', 'synchy'); ?></h3>
				<ol class="synchy-filter-numbered-list">
					<?php foreach ($groups as $key => $group) : ?>
						<li>
							<details class="synchy-filter-collapsible">
								<summary>
									<label class="synchy-toggle" onclick="event.stopPropagation();">
										<input
											type="checkbox"
											name="<?php echo esc_attr(SYNCHY_EXPORT_OPTIONS); ?>[<?php echo esc_attr($key); ?>]"
											value="1"
											<?php checked(!empty($options[$key])); ?>
										/>
										<span><?php echo esc_html($group['label']); ?></span>
									</label>
								</summary>
								<div class="synchy-filter-collapsible__body">
									<p><?php echo esc_html($group['description']); ?></p>
									<div class="synchy-patterns">
										<?php foreach ($group['patterns'] as $pattern) : ?>
											<code><?php echo esc_html($pattern); ?></code>
										<?php endforeach; ?>
									</div>
								</div>
							</details>
						</li>
					<?php endforeach; ?>
				</ol>

				<details class="synchy-filter-collapsible synchy-filter-collapsible--custom">
					<summary><?php esc_html_e('Custom Excludes', 'synchy'); ?></summary>
					<div class="synchy-filter-collapsible__body">
						<p class="synchy-field-note">
							<?php esc_html_e('Enter one path or glob per line. These will be added on top of the default filters above.', 'synchy'); ?>
						</p>
						<textarea
							class="large-text code"
							rows="8"
							name="<?php echo esc_attr(SYNCHY_EXPORT_OPTIONS); ?>[custom_excludes]"
							placeholder=".env\nwp-content/synchy-temp/\ncustom-cache/"
						><?php echo esc_textarea((string) $options['custom_excludes']); ?></textarea>
					</div>
				</details>

				<h3><?php esc_html_e('Package Output', 'synchy'); ?></h3>
				<div class="synchy-field-grid">
					<div class="synchy-field">
						<label class="synchy-label" for="synchy-output-directory"><?php esc_html_e('Save path', 'synchy'); ?></label>
						<div class="synchy-input-row">
							<input
								id="synchy-output-directory"
								type="text"
								class="regular-text code"
								name="<?php echo esc_attr(SYNCHY_EXPORT_OPTIONS); ?>[output_directory]"
								value="<?php echo esc_attr((string) $options['output_directory']); ?>"
								data-synchy-output-directory
							/>
							<button type="button" class="button" data-synchy-browse><?php esc_html_e('Browse', 'synchy'); ?></button>
							<button type="button" class="button" data-synchy-use-default data-default-path="<?php echo esc_attr(synchy_get_default_output_directory()); ?>"><?php esc_html_e('Default', 'synchy'); ?></button>
						</div>
					</div>

					<div class="synchy-field">
						<label class="synchy-label" for="synchy-package-name"><?php esc_html_e('Package name', 'synchy'); ?></label>
						<input
							id="synchy-package-name"
							type="text"
							class="regular-text"
							name="<?php echo esc_attr(SYNCHY_EXPORT_OPTIONS); ?>[package_name]"
							value="<?php echo esc_attr((string) $options['package_name']); ?>"
							placeholder="<?php echo esc_attr(synchy_strip_package_timestamp($default_package_name)); ?>"
							data-synchy-package-name
						/>
					</div>
				</div>

				<div class="synchy-package">
					<div><code data-synchy-archive-preview><?php echo esc_html($archive_preview); ?></code></div>
					<div><code data-synchy-installer-preview><?php echo esc_html($installer_preview); ?></code></div>
					<div><code data-synchy-manifest-preview><?php echo esc_html($manifest_preview); ?></code></div>
				</div>
			</div>
		</form>
	</div>
	<?php
}
function synchy_render_export_import_page(array $current): void
{
	$options = synchy_get_export_options();
	$groups = synchy_get_export_filter_groups();
	$export_history = synchy_get_export_history();
	$running_job = synchy_get_running_export_job();
	$default_package_name = synchy_get_default_package_name();
	$package_preview_base = synchy_get_stamped_package_name((string) $options['package_name']);
	$archive_preview = $package_preview_base . '.zip';
	$installer_preview = $package_preview_base . '-installer.php';
	$manifest_preview = $package_preview_base . '-manifest.json';
	?>
	<div class="wrap synchy-admin">
		<?php synchy_render_notice(); ?>
		<div class="synchy-shell">
			<div class="synchy-quick-links-menu">
				<?php synchy_render_export_history($export_history, 'synchy-export'); ?>
				<?php synchy_render_ddev_export_instructions(); ?>
				<?php synchy_render_cli_restore_instructions(); ?>
				<?php synchy_render_hostinger_export_instructions(); ?>
				<?php synchy_render_what_import_does_instructions(); ?>
			</div>

			<div class="synchy-split-columns">
				<?php
				synchy_render_export_column(
					$options,
					$groups,
					$running_job,
					$archive_preview,
					$installer_preview,
					$manifest_preview,
					$default_package_name
				);
				synchy_render_import_column();
				?>
			</div>

			<?php synchy_render_export_readme_panel($options); ?>
		</div>
	</div>

	<div class="synchy-modal is-hidden" data-synchy-directory-modal aria-hidden="true">
		<div class="synchy-modal__backdrop" data-synchy-modal-close></div>
		<div class="synchy-modal__dialog" role="dialog" aria-modal="true" aria-labelledby="synchy-folder-browser-title">
			<div class="synchy-modal__header">
				<h2 id="synchy-folder-browser-title"><?php esc_html_e('Choose Export Folder', 'synchy'); ?></h2>
				<button type="button" class="button-link" data-synchy-modal-close><?php esc_html_e('Close', 'synchy'); ?></button>
			</div>
			<p class="synchy-modal__path" data-synchy-directory-current>./</p>
			<div class="synchy-modal__actions">
				<button type="button" class="button" data-synchy-directory-up><?php esc_html_e('Up One Level', 'synchy'); ?></button>
				<button type="button" class="button button-primary" data-synchy-directory-select><?php esc_html_e('Use This Folder', 'synchy'); ?></button>
			</div>
			<div class="synchy-directory-list" data-synchy-directory-list></div>
		</div>
	</div>
	<?php
}

function synchy_render_schedule_page(array $current): void
{
	?>
	<div class="wrap synchy-admin">
		<?php synchy_render_notice(); ?>
		<div class="synchy-shell">
			<div class="synchy-hero">
				<div>
					<p class="synchy-eyebrow"><?php esc_html_e('Automation Workflow', 'synchy'); ?></p>
					<h1><?php echo esc_html($current['headline']); ?></h1>
					<p class="synchy-description"><?php echo esc_html($current['description']); ?></p>
				</div>
				<div class="synchy-status">
					<span class="synchy-status__dot" aria-hidden="true"></span>
					<?php esc_html_e('Not ready', 'synchy'); ?>
				</div>
			</div>

			<div class="synchy-panel synchy-panel--danger synchy-panel--wide">
				<div class="synchy-stack synchy-stack--compact">
					<div>
						<p class="synchy-panel__eyebrow synchy-panel__eyebrow--danger"><?php esc_html_e('Not Ready Yet', 'synchy'); ?></p>
						<h2><?php esc_html_e('Scheduled backups are not connected yet.', 'synchy'); ?></h2>
						<p>
							<?php esc_html_e('This area does not create or run automated jobs yet. Use the manual workflows below until scheduling is built and validated.', 'synchy'); ?>
						</p>
					</div>
					<ul class="synchy-checklist">
						<li><?php esc_html_e('Working now: Export builds a full package on demand with archive history and downloads.', 'synchy'); ?></li>
						<li><?php esc_html_e('Working now: Import places installer.php and smaller packages on the destination for manual restore.', 'synchy'); ?></li>
							<li><?php esc_html_e('Not ready yet: recurring schedules, retention automation, unattended remote jobs, and email/reporting around scheduled runs.', 'synchy'); ?></li>
					</ul>
				</div>
			</div>

			<div class="synchy-grid">
				<div class="synchy-panel">
					<h2><?php esc_html_e('Use These Instead', 'synchy'); ?></h2>
					<ul class="synchy-checklist">
						<li><?php esc_html_e('Use Export when you want a fresh manual backup package right now.', 'synchy'); ?></li>
						<li><?php esc_html_e('Use Import on the destination site when you want to place installer.php or a smaller package manually.', 'synchy'); ?></li>
						</ul>
				</div>

				<div class="synchy-panel synchy-panel--muted">
					<h2><?php esc_html_e('What Is Still Missing', 'synchy'); ?></h2>
					<ul class="synchy-checklist">
						<li><?php esc_html_e('Choosing schedules like hourly, daily, or weekly.', 'synchy'); ?></li>
						<li><?php esc_html_e('Queueing jobs reliably in WP-Cron or a server cron runner.', 'synchy'); ?></li>
						<li><?php esc_html_e('Automatic cleanup, retention, notifications, and failed-run recovery.', 'synchy'); ?></li>
					</ul>
				</div>
			</div>
		</div>
	</div>
	<?php
}

function synchy_render_incremental_site_sync_page(array $current): void
{
	$options = synchy_get_site_sync_options();
	$visible_sync_job = synchy_get_visible_sync_job();
	$running_job = (($visible_sync_job['status'] ?? '') === 'running') ? $visible_sync_job : [];
	$connection_state = synchy_get_current_sync_connection_state($options);
	$sync_stage_items = synchy_get_sync_stage_items($running_job);
	$password_hint = synchy_get_site_sync_password_hint($options);
	$scope_definitions = synchy_get_sync_scope_definitions();
	$scope_status = synchy_get_sync_scope_status($options);
	$last_sync_time = synchy_get_sync_last_time();
	$status = synchy_get_sync_status();
	$status_state = (string) ($status['status'] ?? '');
	$status_badge = __('Out of Sync', 'synchy');
	$status_badge_class = 'synchy-badge--danger synchy-badge--attention';
	$status_message = __('No Sync has completed yet. The first Sync sends a baseline for the selected folders and database tables. Later Sync runs send deltas only.', 'synchy');
	$status_destination = (string) ($status['destinationUrl'] ?? $options['destination_url'] ?? __('Not set', 'synchy'));
	$status_mode = ucfirst((string) ($status['mode'] ?? ($last_sync_time > 0 ? 'delta' : 'baseline')));
	$status_duration = !empty($status['durationSeconds']) ? synchy_format_sync_duration((float) $status['durationSeconds']) : __('N/A', 'synchy');
	$pending_badge = $last_sync_time > 0 ? __('Delta', 'synchy') : __('Baseline', 'synchy');
	$pending_message = __('Run Preview to see how many files and database rows Backup & Restore will sync before anything is sent.', 'synchy');
	$pending_batch_counter = '';
	$pending_tree_classes = 'synchy-sync-tree is-hidden';
	$pending_tree_html = '';
	$pending_running_warning = false;
	$full_sync_status = (string) ($visible_sync_job['status'] ?? '');

	if (
		(string) ($visible_sync_job['run_mode'] ?? '') === 'full'
		&& in_array($full_sync_status, ['running', 'paused', 'failed_partial'], true)
	) {
		$pending_badge = $full_sync_status === 'running'
			? __('Sync Job Running', 'synchy')
			: ($full_sync_status === 'paused' ? __('Paused', 'synchy') : __('Resume ready', 'synchy'));
		$pending_running_warning = $full_sync_status === 'running';
		$pending_message = (string) ($visible_sync_job['message'] ?? __('Full Sync batches are in progress.', 'synchy'));
		$total_batches = max(0, (int) ($visible_sync_job['total_batches'] ?? 0));
		$completed_batches = max(0, (int) ($visible_sync_job['completed_batches'] ?? 0));
		$current_batch_index = max(0, (int) ($visible_sync_job['current_batch_index'] ?? 0));
		$running_count = $full_sync_status === 'running' && $current_batch_index > $completed_batches ? 1 : 0;

		if ($total_batches > 0) {
			$pending_batch_counter = sprintf(
				/* translators: 1: completed batches, 2: total batches */
				__('%1$s / %2$s batches complete', 'synchy'),
				number_format_i18n($completed_batches),
				number_format_i18n($total_batches)
			);

			if ($running_count > 0) {
				$pending_batch_counter .= ' | ' . sprintf(
					/* translators: 1: current batch, 2: total batches */
					__('1 running (%1$s of %2$s)', 'synchy'),
					number_format_i18n($current_batch_index),
					number_format_i18n($total_batches)
				);
			}
		}

		$batches = array_values(array_filter((array) ($visible_sync_job['batches'] ?? []), 'is_array'));

		if ($batches !== []) {
			$pending_tree_classes = 'synchy-sync-tree';
			ob_start();
			?>
			<div class="synchy-sync-tree__section">
				<h4><?php esc_html_e('Batches', 'synchy'); ?></h4>
				<?php foreach ($batches as $batch) : ?>
					<?php
					$batch_status = (string) ($batch['status'] ?? 'pending');
					$marker = $batch_status === 'complete' ? '[x]' : ($batch_status === 'running' ? '[>]' : ($batch_status === 'failed' ? '[!]' : '[ ]'));
					$detail = (int) ($batch['file_count'] ?? 0) > 0
						? sprintf(
							/* translators: 1: file count, 2: byte count */
							__('%1$s files | %2$s bytes', 'synchy'),
							number_format_i18n((int) ($batch['file_count'] ?? 0)),
							size_format((int) ($batch['work_units'] ?? 0))
						)
						: sprintf(
							/* translators: %s: row count */
							__('%s rows', 'synchy'),
							number_format_i18n((int) ($batch['db_rows'] ?? 0))
						);
					?>
					<div class="synchy-sync-tree__node">
						<div class="synchy-sync-tree__toggle">
							<span>
								<strong><?php echo esc_html($marker . ' ' . (string) ($batch['label'] ?? '')); ?></strong>
								<small><?php echo esc_html($detail); ?></small>
							</span>
						</div>
						<?php if (!empty($batch['error_message'])) : ?>
							<p class="synchy-sync-tree__sample"><?php echo esc_html((string) $batch['error_message']); ?></p>
						<?php endif; ?>
					</div>
				<?php endforeach; ?>
			</div>
			<?php
			$pending_tree_html = (string) ob_get_clean();
		}
	} elseif ((string) ($status['status'] ?? '') === 'running') {
		$pending_badge = __('Sync Job Running', 'synchy');
		$pending_running_warning = true;
		$pending_message = (string) ($status['message'] ?? __('Full Sync batches are in progress.', 'synchy'));

		if (preg_match('/(\d+)\s+batches\s+planned/i', $pending_message, $matches)) {
			$pending_batch_counter = sprintf(
				/* translators: %s: total batches */
				__('0 / %s batches complete', 'synchy'),
				number_format_i18n((int) $matches[1])
			);
		}
	}
	$connection_state_status = (string) ($connection_state['status'] ?? '');
	$connection_badge = __('Pending', 'synchy');
	$connection_message = __('Use Test Connection to verify the destination Backup & Restore receiver.', 'synchy');
	$connection_inline_badge = __('Not checked', 'synchy');
	$connection_inline_class = 'synchy-badge synchy-badge--muted';
	$connection_remote_site = isset($connection_state['remoteSite']) && is_array($connection_state['remoteSite']) ? $connection_state['remoteSite'] : [];
	$connection_panel_classes = 'synchy-panel synchy-site-sync-result is-hidden';
	$status_summary = sprintf(
		/* translators: 1: last sync timestamp, 2: destination URL, 3: files synced, 4: DB rows synced, 5: mode, 6: duration */
		__('Last Sync: %1$s | %2$s | %3$s files | %4$s DB rows | %5$s | %6$s', 'synchy'),
		$last_sync_time > 0 ? get_date_from_gmt(gmdate('Y-m-d H:i:s', $last_sync_time), get_option('date_format') . ' ' . get_option('time_format')) : __('Never', 'synchy'),
		$status_destination,
		number_format_i18n((int) ($status['filesSynced'] ?? 0)),
		number_format_i18n((int) ($status['dbRowsSynced'] ?? 0)),
		$status_mode,
		$status_duration
	);

	if ($status_state === 'success') {
		$status_badge = __('In Sync', 'synchy');
		$status_badge_class = 'synchy-badge--connected';
		$status_message = (string) ($status['message'] ?? __('The most recent Sync completed successfully.', 'synchy'));
	} elseif ($status_state === 'error') {
		$status_badge = __('Sync Error', 'synchy');
		$status_badge_class = 'synchy-badge--danger synchy-badge--attention';
		$status_message = (string) ($status['message'] ?? __('The most recent Sync failed.', 'synchy'));
		$status_summary = $status_message;
	} elseif ($status_state === 'idle') {
		$status_badge = __('In Sync', 'synchy');
		$status_badge_class = 'synchy-badge--connected';
		$status_message = (string) ($status['message'] ?? __('No file or database changes were detected for Sync.', 'synchy'));
	} elseif ($status_state === 'running') {
		$status_badge = __('Syncing...', 'synchy');
		$status_badge_class = 'synchy-badge--active';
	} elseif (!$scope_status['hasPendingBaseline']) {
		$status_badge = __('Out of Sync', 'synchy');
	}

	$connection_remote_version = (string) ($connection_remote_site['sentinelVersion'] ?? $connection_remote_site['pluginVersion'] ?? '');
	$connection_local_version = synchy_get_display_version();
	$connection_needs_update = $connection_state_status === 'connected' && $connection_remote_version !== '' && $connection_local_version !== '' && version_compare($connection_remote_version, $connection_local_version, '<');

	if ($connection_state_status === 'connected') {
		$connection_badge = $connection_needs_update
			? sprintf(
				/* translators: %s: destination plugin version */
				__('Live Sentinel %s', 'synchy'),
				$connection_remote_version
			)
			: __('Connection ready', 'synchy');
		$connection_message = (string) ($connection_state['message'] ?? __('Destination site is ready for Sync.', 'synchy'));
		$connection_inline_badge = __('Connected', 'synchy');
		$connection_inline_class = 'synchy-badge synchy-badge--connected';
		$connection_panel_classes = 'synchy-panel synchy-site-sync-result';
	} elseif ($connection_state_status === 'error') {
		$connection_badge = __('Connection failed', 'synchy');
		$connection_message = (string) ($connection_state['message'] ?? __('Synchy could not connect to the destination site.', 'synchy'));
		$connection_inline_badge = __('Failed', 'synchy');
		$connection_inline_class = 'synchy-badge synchy-badge--warning';
		$connection_panel_classes = 'synchy-panel synchy-site-sync-result';
	} elseif ((string) ($options['destination_url'] ?? '') === '' || (string) ($options['destination_username'] ?? '') === '' || (string) ($options['destination_application_password'] ?? '') === '') {
		$connection_inline_badge = __('Incomplete', 'synchy');
	}
	?>
	<?php
	$site_role = synchy_get_site_role();
	$site_role_labels = synchy_get_site_role_labels();
	?>
	<div class="wrap synchy-admin">
		<?php synchy_render_notice(); ?>
		<div class="synchy-shell">
			<div class="synchy-panel synchy-site-role-panel">
				<form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" class="synchy-form">
					<input type="hidden" name="action" value="synchy_save_site_role" />
					<?php wp_nonce_field('synchy_save_site_role', 'synchy_site_role_nonce'); ?>
					<div class="synchy-input-row synchy-site-role-row">
						<strong class="synchy-site-role-label"><?php esc_html_e('This site is:', 'synchy'); ?></strong>
						<div class="synchy-role-group" role="radiogroup">
							<?php foreach ($site_role_labels as $role_key => $role_label) : ?>
								<?php $role_input_id = 'synchy-site-role-' . ($role_key === '' ? 'unset' : $role_key); ?>
								<input
									type="radio"
									id="<?php echo esc_attr($role_input_id); ?>"
									name="synchy_site_role"
									value="<?php echo esc_attr($role_key); ?>"
									class="synchy-role-option-input"
									<?php checked($site_role, $role_key); ?>
								/>
								<label for="<?php echo esc_attr($role_input_id); ?>" class="synchy-role-option synchy-role-option--<?php echo esc_attr($role_key === '' ? 'unset' : $role_key); ?>">
									<?php echo esc_html($role_label); ?>
								</label>
							<?php endforeach; ?>
						</div>
						<button type="submit" class="button button-primary"><?php esc_html_e('Save', 'synchy'); ?></button>
						<?php if ($site_role === 'live') : ?>
							<span class="synchy-badge synchy-badge--attention"><?php esc_html_e('Push controls hidden on this site', 'synchy'); ?></span>
						<?php endif; ?>
					</div>
					<label class="synchy-sync-disabled-toggle">
						<input type="checkbox" name="synchy_sync_disabled" value="1" <?php checked(synchy_is_sync_disabled()); ?> />
						<span><?php esc_html_e('Disable incoming Sync on this site (blocks every dev/source site from pushing here, regardless of role)', 'synchy'); ?></span>
					</label>
				</form>
			</div>

			<?php if ($site_role === 'live') : ?>
				<?php synchy_render_live_site_sync_view(); ?>
			<?php else : ?>

			<form method="post" action="<?php echo esc_url(synchy_get_site_sync_save_url()); ?>" class="synchy-form" data-synchy-sync-form>
				<?php synchy_render_site_sync_save_fields(); ?>
				<?php /* No sync_scope_selection_present flag here on purpose: there is no working checkbox UI on this
				page that lets an admin change scopes, so this form must never claim to be submitting scope changes --
				doing so with no scope values actually present would make synchy_sanitize_site_sync_options() zero out
				every scope on the very next Preview/Push/Full Sync click. Scopes are read from the saved options via
				the $existing fallback below instead. */ ?>

				<div class="synchy-grid synchy-sync-workflow-grid">
					<div class="synchy-panel synchy-sync-control-panel" data-synchy-sync-status-panel data-synchy-sync-pending-panel>
						<div class="synchy-stack__split">
							<h2><?php esc_html_e('Workflow', 'synchy'); ?></h2>
							<span class="synchy-badge synchy-badge--hero <?php echo esc_attr($status_badge_class); ?>" data-synchy-sync-status-badge><?php echo esc_html($status_badge); ?></span>
						</div>
						<p class="synchy-status-line" data-synchy-sync-status-summary><?php echo esc_html($status_summary); ?></p>

						<?php $sync_scope_help = synchy_build_sync_scope_help_sections($options); ?>

						<div class="synchy-input-row synchy-sync-action-row">
							<button type="button" class="button synchy-action-button synchy-action-button--preview" data-synchy-preview-sync><?php esc_html_e('Preview', 'synchy'); ?></button>
							<button type="button" class="button synchy-action-button synchy-action-button--push" data-synchy-run-sync disabled><?php esc_html_e('Push', 'synchy'); ?></button>
							<button type="button" class="button button-primary button-large synchy-action-button synchy-action-button--full" data-synchy-run-full-sync disabled><?php esc_html_e('Full Sync', 'synchy'); ?></button>
							<button type="button" class="button synchy-action-button synchy-action-button--help" data-synchy-scope-help-open title="<?php esc_attr_e('What does Sync include and exclude?', 'synchy'); ?>">
								<?php esc_html_e('What Syncs?', 'synchy'); ?>
							</button>
							<button type="button" class="button synchy-action-button synchy-action-button--muted" data-synchy-pause-sync disabled><?php esc_html_e('Pause Sync', 'synchy'); ?></button>
							<button type="button" class="button synchy-action-button synchy-action-button--muted" data-synchy-resume-sync disabled><?php esc_html_e('Resume Sync', 'synchy'); ?></button>
							<button type="button" class="button button-link-delete synchy-action-button synchy-action-button--danger" data-synchy-reset-sync><?php esc_html_e('Cancel', 'synchy'); ?></button>
							<button type="button" class="button synchy-action-button synchy-action-button--baseline" data-synchy-mark-baseline><?php esc_html_e('Set Baseline', 'synchy'); ?></button>
						</div>
						<p class="synchy-field-note" data-synchy-sync-target-note>
							<?php
							printf(
								/* translators: %s: destination URL */
								esc_html__('Sync sends changes only to %s.', 'synchy'),
								esc_html((string) ($options['destination_url'] ?: __('the destination URL above', 'synchy')))
							);
							?>
						</p>
						<p class="synchy-field-note synchy-field-note--warning">
							<?php esc_html_e('Posts and pages on the destination mirror this site. Full Sync removes destination posts and pages that don\'t exist here; a normal Sync removes ones you deleted here.', 'synchy'); ?>
						</p>

						<div class="synchy-modal is-hidden" data-synchy-scope-help-modal aria-hidden="true">
							<div class="synchy-modal__backdrop" data-synchy-scope-help-close></div>
							<div class="synchy-modal__dialog" role="dialog" aria-modal="true" aria-labelledby="synchy-scope-help-title">
								<div class="synchy-modal__header">
									<h2 id="synchy-scope-help-title"><?php esc_html_e('What Sync includes and excludes', 'synchy'); ?></h2>
									<button type="button" class="button-link" data-synchy-scope-help-close><?php esc_html_e('Close', 'synchy'); ?></button>
								</div>
								<p class="synchy-field-note">
									<?php
									printf(
										/* translators: 1: active theme name, 2: installed theme count, 3: installed plugin count */
										esc_html__('Active theme: %1$s. %2$d theme(s) and %3$d plugin(s) installed on this site.', 'synchy'),
										esc_html((string) $sync_scope_help['activeTheme']),
										count($sync_scope_help['installedThemes']),
										(int) $sync_scope_help['installedPluginCount']
									);
									?>
								</p>
								<h3><?php esc_html_e('Syncs to the live site right now:', 'synchy'); ?></h3>
								<ul class="synchy-scope-help__list">
									<?php foreach ($sync_scope_help['syncs'] as $line) : ?>
										<li><?php echo esc_html($line); ?></li>
									<?php endforeach; ?>
								</ul>
								<h3><?php esc_html_e('Never syncs:', 'synchy'); ?></h3>
								<ul class="synchy-scope-help__list">
									<?php foreach ($sync_scope_help['neverSyncs'] as $line) : ?>
										<li><?php echo esc_html($line); ?></li>
									<?php endforeach; ?>
								</ul>
							</div>
						</div>

						<div class="synchy-status-pending-grid">
							<div class="synchy-stage-status synchy-stage-status--compact">
								<p class="synchy-stage-status__label"><?php esc_html_e('Sync Stage Status', 'synchy'); ?></p>
								<div class="synchy-export-stages synchy-export-stages--inline" data-synchy-sync-stages>
									<?php foreach ($sync_stage_items as $stage) : ?>
										<div class="synchy-export-stage is-<?php echo esc_attr((string) $stage['state']); ?>">
											<span class="synchy-export-stage__indicator" aria-hidden="true"></span>
											<div class="synchy-export-stage__content">
												<strong><?php echo esc_html((string) $stage['label']); ?></strong>
											</div>
										</div>
									<?php endforeach; ?>
								</div>
							</div>

							<div class="synchy-pending-summary">
								<div class="synchy-stack__split">
									<strong><?php esc_html_e('Pending Changes', 'synchy'); ?></strong>
									<span class="synchy-badge" data-synchy-sync-preview-badge><?php echo esc_html($pending_badge); ?></span>
								</div>
								<p class="synchy-field-note" data-synchy-sync-preview-message><?php echo esc_html($pending_message); ?></p>
								<p class="synchy-field-note<?php echo $pending_batch_counter === '' ? ' is-hidden' : ''; ?>" data-synchy-sync-batch-counter><?php echo esc_html($pending_batch_counter); ?></p>
								<div class="synchy-sync-warning-banner<?php echo $pending_running_warning ? '' : ' is-hidden'; ?>" data-synchy-sync-running-warning>
									<span class="synchy-sync-warning-banner__icon" aria-hidden="true">⚠</span>
									<span><?php esc_html_e('A Sync job is actively running. Do not make changes to this site (content, plugins, or settings) until it finishes — edits made mid-Sync can be lost or cause conflicts.', 'synchy'); ?></span>
								</div>
								<p>
									<button type="button" class="button" data-synchy-export-pending disabled><?php esc_html_e('Export changes', 'synchy'); ?></button>
									<span class="synchy-field-note" data-synchy-export-pending-status></span>
								</p>
								<div class="<?php echo esc_attr($pending_tree_classes); ?>" data-synchy-sync-preview-tree><?php echo wp_kses_post($pending_tree_html); ?></div>
							</div>
						</div>
					</div>

					<div class="synchy-panel synchy-panel--muted synchy-sync-connection-panel">
						<div class="synchy-stack__split">
							<h2><?php esc_html_e('Destination & Connection', 'synchy'); ?></h2>
							<span class="<?php echo esc_attr($connection_inline_class); ?>" data-synchy-sync-inline-status><?php echo esc_html($connection_inline_badge); ?></span>
						</div>

						<div class="synchy-sync-connection-form">
							<?php synchy_render_site_sync_profile_switcher(); ?>

							<div class="synchy-field">
								<label class="synchy-label" for="synchy-sync-destination-url"><?php esc_html_e('WordPress URL', 'synchy'); ?></label>
								<input
									id="synchy-sync-destination-url"
									type="url"
									class="regular-text code"
									name="<?php echo esc_attr(SYNCHY_SITE_SYNC_OPTIONS); ?>[destination_url]"
									value="<?php echo esc_attr((string) $options['destination_url']); ?>"
									placeholder="https://live-site.com"
									data-synchy-sync-url
								/>
							</div>

							<div class="synchy-field">
								<label class="synchy-label" for="synchy-sync-destination-username"><?php esc_html_e('Username', 'synchy'); ?></label>
								<input
									id="synchy-sync-destination-username"
									type="text"
									class="regular-text"
									name="<?php echo esc_attr(SYNCHY_SITE_SYNC_OPTIONS); ?>[destination_username]"
									value="<?php echo esc_attr((string) $options['destination_username']); ?>"
									autocomplete="username"
									data-synchy-sync-username
								/>
							</div>

							<div class="synchy-field synchy-sync-password-field">
								<label class="synchy-label" for="synchy-sync-destination-password"><?php esc_html_e('Application Password', 'synchy'); ?></label>
								<input
									id="synchy-sync-destination-password"
									type="password"
									class="regular-text"
									name="<?php echo esc_attr(SYNCHY_SITE_SYNC_OPTIONS); ?>[destination_application_password]"
									value=""
									autocomplete="new-password"
									placeholder="<?php esc_attr_e('Leave blank to keep saved password', 'synchy'); ?>"
									data-synchy-sync-password
									data-has-saved-password="<?php echo !empty($options['destination_application_password']) ? '1' : '0'; ?>"
								/>
								<p class="synchy-field-note"><?php echo esc_html($password_hint); ?></p>
							</div>

							<div class="synchy-sync-connection-actions">
								<button type="submit" class="button" data-synchy-save-sync disabled><?php esc_html_e('Save', 'synchy'); ?></button>
								<button type="button" class="button" data-synchy-test-sync><?php esc_html_e('Test + Update + Preview', 'synchy'); ?></button>
								<label class="synchy-toggle">
									<input
										type="checkbox"
										name="<?php echo esc_attr(SYNCHY_SITE_SYNC_OPTIONS); ?>[verify_ssl]"
										value="1"
										<?php checked(!empty($options['verify_ssl'])); ?>
										data-synchy-sync-verify-ssl
									/>
									<span><?php esc_html_e('Verify HTTPS', 'synchy'); ?></span>
								</label>
							</div>
						</div>

						<div class="synchy-connection-summary<?php echo $connection_state_status === '' ? ' is-hidden' : ''; ?>" data-synchy-sync-connection-result>
							<div class="synchy-stack__split">
								<strong><?php esc_html_e('Connection Check', 'synchy'); ?></strong>
								<span class="synchy-badge" data-synchy-sync-connection-badge><?php echo esc_html($connection_badge); ?></span>
							</div>
							<p class="synchy-field-note" data-synchy-sync-connection-message><?php echo esc_html($connection_message); ?></p>
							<div class="synchy-export-meta synchy-detail-grid" data-synchy-sync-connection-meta>
							</div>
							<div class="synchy-update-row">
								<button type="button" class="button<?php echo $connection_needs_update ? '' : ' is-hidden'; ?>" data-synchy-update-remote-synchy><?php esc_html_e('Update Live Sentinel', 'synchy'); ?></button>
								<p class="synchy-field-note<?php echo !$connection_needs_update && $connection_state_status === 'connected' ? ' is-hidden' : ''; ?>" data-synchy-update-remote-note>
									<?php
									echo esc_html(
										$connection_needs_update
											? sprintf(
												/* translators: 1: destination plugin version, 2: local plugin version */
												__('Destination update available: %1$s -> %2$s', 'synchy'),
												$connection_remote_version,
												$connection_local_version
											)
											: __('Run or wait for the connection check to compare Sentinel versions.', 'synchy')
									);
									?>
								</p>
							</div>

							<div class="synchy-override-version-row">
								<label class="synchy-label" for="synchy-override-site-version"><?php esc_html_e('Override version', 'synchy'); ?></label>
								<div class="synchy-input-row">
									<input
										id="synchy-override-site-version"
										type="text"
										class="regular-text code"
										placeholder="<?php esc_attr_e('e.g. 1.0.1', 'synchy'); ?>"
										pattern="\d+\.\d+\.\d+"
										data-synchy-override-site-version-input
									/>
									<button type="button" class="button" data-synchy-override-site-version-apply><?php esc_html_e('Set Local Version', 'synchy'); ?></button>
								</div>
								<p class="synchy-field-note"><?php esc_html_e('Force the local site version if the live site is showing a stale or incorrect version.', 'synchy'); ?></p>
								<p class="synchy-field-note is-hidden" data-synchy-override-site-version-message></p>
							</div>
						</div>
					</div>
				</div>

				<?php foreach ($scope_definitions as $scope_id => $scope) : ?>
					<input
						type="hidden"
						data-synchy-sync-scope
						data-scope-id="<?php echo esc_attr((string) $scope_id); ?>"
						value="<?php echo !empty($options[(string) $scope['option_key']]) ? '1' : '0'; ?>"
					/>
				<?php endforeach; ?>
			</form>

			<div class="synchy-panel synchy-sync-scope-toggles">
				<h2><?php esc_html_e('Sync Scope', 'synchy'); ?></h2>
				<p class="synchy-field-note"><?php esc_html_e('Turn off anything you do not want this Sync connection to ever touch. Click the help icon above for what each one means in plain terms.', 'synchy'); ?></p>
				<form method="post" action="<?php echo esc_url(synchy_get_site_sync_save_url()); ?>" class="synchy-form" data-synchy-scope-toggle-form>
					<?php synchy_render_site_sync_save_fields(); ?>
					<?php /* destination_url/username aren't preserved-if-blank the way the saved app password is
					(see synchy_sanitize_site_sync_options()) -- carry the current values forward so submitting only
					the scope toggles below can't blank out the connection. */ ?>
					<input type="hidden" name="<?php echo esc_attr(SYNCHY_SITE_SYNC_OPTIONS); ?>[destination_url]" value="<?php echo esc_attr((string) $options['destination_url']); ?>" />
					<input type="hidden" name="<?php echo esc_attr(SYNCHY_SITE_SYNC_OPTIONS); ?>[destination_username]" value="<?php echo esc_attr((string) $options['destination_username']); ?>" />
					<input type="hidden" name="<?php echo esc_attr(SYNCHY_SITE_SYNC_OPTIONS); ?>[verify_ssl]" value="<?php echo !empty($options['verify_ssl']) ? '1' : '0'; ?>" />
					<input type="hidden" name="<?php echo esc_attr(SYNCHY_SITE_SYNC_OPTIONS); ?>[sync_scope_selection_present]" value="1" />
					<div class="synchy-sync-scope-toggle-grid">
						<?php foreach ($scope_definitions as $scope_id => $scope) : ?>
							<label class="synchy-sync-scope-toggle" data-synchy-scope-toggle-label data-scope-id="<?php echo esc_attr((string) $scope_id); ?>">
								<input
									type="checkbox"
									name="<?php echo esc_attr(SYNCHY_SITE_SYNC_OPTIONS); ?>[<?php echo esc_attr((string) $scope['option_key']); ?>]"
									value="1"
									data-synchy-scope-toggle-checkbox
									data-scope-id="<?php echo esc_attr((string) $scope_id); ?>"
									<?php checked(!empty($options[(string) $scope['option_key']])); ?>
								/>
								<span><?php echo esc_html((string) $scope['label']); ?></span>
							</label>
						<?php endforeach; ?>
					</div>
					<button type="submit" class="button button-primary"><?php esc_html_e('Save Sync Scope', 'synchy'); ?></button>
				</form>
			</div>

			<p class="synchy-purge-trigger-row">
				<button type="button" class="synchy-purge-trigger" data-synchy-purge-open>purge</button>
			</p>

			<div class="synchy-modal is-hidden" data-synchy-purge-modal aria-hidden="true">
				<div class="synchy-modal__backdrop" data-synchy-purge-close></div>
				<div class="synchy-modal__dialog synchy-purge-dialog" role="dialog" aria-modal="true" aria-labelledby="synchy-purge-title">
					<div class="synchy-modal__header">
						<h2 id="synchy-purge-title"><?php esc_html_e('Purge & Sync (Beta)', 'synchy'); ?></h2>
						<button type="button" class="button-link" data-synchy-purge-close><?php esc_html_e('Close', 'synchy'); ?></button>
					</div>

					<div data-synchy-purge-step="beta">
						<p class="synchy-field-note synchy-field-note--warning">
							<?php esc_html_e('This is a Beta feature. It permanently deletes content on the destination site that does not exist on this site -- posts, pages, and/or plugin folders, depending on what you select later. There is no undo through Sync. Read every step before continuing.', 'synchy'); ?>
						</p>
						<button type="button" class="button button-primary" data-synchy-purge-ack-beta><?php esc_html_e('I understand, continue', 'synchy'); ?></button>
					</div>

					<div data-synchy-purge-step="backup" class="is-hidden">
						<p class="synchy-field-note"><?php esc_html_e('Before anything can be deleted, the destination must be backed up. This runs a real Export of the destination site right now.', 'synchy'); ?></p>
						<button type="button" class="button button-primary" data-synchy-purge-run-backup><?php esc_html_e('Run destination backup now', 'synchy'); ?></button>
						<p class="synchy-field-note" data-synchy-purge-backup-status></p>
						<p class="synchy-field-note is-hidden" data-synchy-purge-backup-download>
							<a href="#" target="_blank" rel="noopener" data-synchy-purge-backup-download-link class="button"><?php esc_html_e('Download this backup now', 'synchy'); ?></a>
						</p>
						<button type="button" class="button button-primary is-hidden" data-synchy-purge-backup-continue-to-scopes><?php esc_html_e('Continue to Purge scopes', 'synchy'); ?></button>
					</div>

					<div data-synchy-purge-step="scopes" class="is-hidden">
						<p class="synchy-field-note"><?php esc_html_e('Backup confirmed. Choose what to purge:', 'synchy'); ?></p>
						<label class="synchy-sync-scope-toggle"><input type="checkbox" data-synchy-purge-scope value="posts" /> <span><?php esc_html_e('Purge Posts', 'synchy'); ?></span></label>
						<label class="synchy-sync-scope-toggle"><input type="checkbox" data-synchy-purge-scope value="pages" /> <span><?php esc_html_e('Purge Pages', 'synchy'); ?></span></label>
						<label class="synchy-sync-scope-toggle"><input type="checkbox" data-synchy-purge-scope value="pluginFolders" /> <span><?php esc_html_e('Purge Plugins', 'synchy'); ?></span></label>
						<br />
						<button type="button" class="button button-primary" data-synchy-purge-preview><?php esc_html_e('Preview what will be deleted', 'synchy'); ?></button>
					</div>

					<div data-synchy-purge-step="dryrun" class="is-hidden">
						<p class="synchy-field-note synchy-field-note--warning" data-synchy-purge-dryrun-summary></p>
						<div data-synchy-purge-dryrun-list></div>
						<button type="button" class="button button-primary" data-synchy-purge-to-confirm><?php esc_html_e('Continue to final confirmation', 'synchy'); ?></button>
					</div>

					<div data-synchy-purge-step="confirm" class="is-hidden">
						<p class="synchy-field-note synchy-field-note--warning"><?php esc_html_e('This cannot be undone through Sync. Type PURGE exactly to confirm.', 'synchy'); ?></p>
						<input type="text" data-synchy-purge-confirm-text placeholder="PURGE" />
						<button type="button" class="button synchy-action-button synchy-action-button--danger" data-synchy-purge-execute><?php esc_html_e('Execute Purge', 'synchy'); ?></button>
					</div>

					<div data-synchy-purge-step="result" class="is-hidden">
						<p class="synchy-field-note" data-synchy-purge-result-message></p>
						<button type="button" class="button" data-synchy-purge-close><?php esc_html_e('Close', 'synchy'); ?></button>
					</div>
				</div>
			</div>

			<?php endif; ?>
		</div>
	</div>

	<div class="synchy-modal is-hidden" data-synchy-push-confirm-modal aria-hidden="true">
		<div class="synchy-modal__backdrop" data-synchy-push-confirm-cancel></div>
		<div class="synchy-modal__dialog synchy-push-confirm-dialog" role="dialog" aria-modal="true" aria-labelledby="synchy-push-confirm-title">
			<div class="synchy-modal__header">
				<h2 id="synchy-push-confirm-title" data-synchy-push-confirm-title><?php esc_html_e('Push changes?', 'synchy'); ?></h2>
				<button type="button" class="button-link" data-synchy-push-confirm-cancel><?php esc_html_e('Close', 'synchy'); ?></button>
			</div>

			<p class="synchy-field-note"><?php esc_html_e('What will be pushed to the destination:', 'synchy'); ?></p>
			<ul class="synchy-push-confirm-summary" data-synchy-push-confirm-summary></ul>

			<details class="synchy-push-confirm-details">
				<summary><?php esc_html_e('Details', 'synchy'); ?></summary>
				<div class="synchy-push-confirm-details__body" data-synchy-push-confirm-details></div>
			</details>

			<details class="synchy-push-confirm-details" data-synchy-push-confirm-rows-toggle>
				<summary><?php esc_html_e('View database row content', 'synchy'); ?></summary>
				<div class="synchy-push-confirm-details__body">
					<p class="synchy-field-note synchy-field-note--warning">
						<?php esc_html_e('A single row loads quickly. This can take a while to load if a lot of rows are pending -- it fetches and formats the real content of every one.', 'synchy'); ?>
					</p>
					<div data-synchy-push-confirm-rows></div>
				</div>
			</details>

			<div class="synchy-modal__actions">
				<button type="button" class="button" data-synchy-push-confirm-cancel><?php esc_html_e('Cancel', 'synchy'); ?></button>
				<button type="button" class="button button-primary" data-synchy-push-confirm-ok><?php esc_html_e('Push', 'synchy'); ?></button>
			</div>
		</div>
	</div>
	<?php
}

function synchy_render_live_site_sync_view(): void
{
	$history = synchy_get_sync_receive_history();
	?>
	<div class="synchy-panel synchy-live-site-notice">
		<h2><?php esc_html_e('This is your Live site', 'synchy'); ?></h2>
		<p class="synchy-field-note">
			<?php esc_html_e('Push controls (Preview, Full Sync, destination connection) are hidden here on purpose -- a Live site should only ever receive a Sync, never send one. Change this in the "This site is" selector above if that\'s wrong.', 'synchy'); ?>
		</p>
	</div>

	<div class="synchy-panel synchy-sync-history-panel">
		<h2><?php esc_html_e('Sync History', 'synchy'); ?></h2>
		<p class="synchy-field-note"><?php esc_html_e('What this site has received, when, and from where -- most recent first.', 'synchy'); ?></p>
		<?php if ($history === []) : ?>
			<p class="synchy-field-note"><?php esc_html_e('No Syncs have landed on this site yet.', 'synchy'); ?></p>
		<?php else : ?>
			<table class="widefat synchy-sync-history-table">
				<thead>
					<tr>
						<th><?php esc_html_e('When', 'synchy'); ?></th>
						<th><?php esc_html_e('From', 'synchy'); ?></th>
						<th><?php esc_html_e('By', 'synchy'); ?></th>
						<th><?php esc_html_e('What', 'synchy'); ?></th>
					</tr>
				</thead>
				<tbody>
					<?php foreach ($history as $entry) : ?>
						<?php
						$at = strtotime((string) ($entry['at'] ?? ''));
						$mode = (string) ($entry['mode'] ?? '');
						$what = $mode === 'self_update'
							? __('Sentinel plugin self-update', 'synchy')
							: sprintf(
								/* translators: 1: file count, 2: db row count, 3: deleted file count, 4: deleted post count */
								__('%1$d files, %2$d DB rows, %3$d deleted files, %4$d deleted posts', 'synchy'),
								(int) ($entry['filesSynced'] ?? 0),
								(int) ($entry['dbRowsSynced'] ?? 0),
								(int) ($entry['deletedFiles'] ?? 0),
								(int) ($entry['deletedPosts'] ?? 0)
							);
						?>
						<tr>
							<td><?php echo esc_html($at > 0 ? get_date_from_gmt(gmdate('Y-m-d H:i:s', $at), get_option('date_format') . ' ' . get_option('time_format')) : '—'); ?></td>
							<td><?php echo esc_html((string) ($entry['sourceUrl'] ?? '') ?: '—'); ?></td>
							<td><?php echo esc_html((string) ($entry['updatedBy'] ?? '') ?: '—'); ?></td>
							<td><?php echo esc_html($what); ?></td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			</table>
		<?php endif; ?>
	</div>
	<?php
}

function synchy_render_settings_page(array $current): void
{
	$github = synchy_get_github_update_config();
	$export_options = synchy_get_export_options();
	$latest_release = synchy_get_github_release_data();
	$latest_version = $latest_release instanceof WP_Error ? '' : (string) ($latest_release['version'] ?? '');
	$latest_release_url = $latest_release instanceof WP_Error ? (string) ($github['html_url'] ?? '') : (string) ($latest_release['html_url'] ?? '');
	$latest_release_error = $latest_release instanceof WP_Error ? $latest_release->get_error_message() : '';
	$update_available = $latest_version !== '' && version_compare($latest_version, SYNCHY_VERSION, '>');
	$check_updates_url = synchy_get_check_updates_url(admin_url('admin.php?page=synchy-settings'));
	$plugin_upgrade_url = $update_available ? synchy_get_plugin_upgrade_url() : '';
	?>
	<div class="wrap synchy-admin">
		<?php synchy_render_notice(); ?>
		<div class="synchy-shell">
			<div class="synchy-hero">
				<div>
					<p class="synchy-eyebrow"><?php esc_html_e('Plugin Info', 'synchy'); ?></p>
					<h1><?php echo esc_html($current['headline']); ?></h1>
					<p class="synchy-description"><?php echo esc_html($current['description']); ?></p>
				</div>
				<div class="synchy-status">
					<span class="synchy-status__dot" aria-hidden="true"></span>
					<?php echo esc_html(sprintf(__('v%s', 'synchy'), SYNCHY_VERSION)); ?>
				</div>
			</div>

			<div class="synchy-grid synchy-grid--export">
				<div class="synchy-panel">
					<h2><?php esc_html_e('Settings Snapshot', 'synchy'); ?></h2>
					<div class="synchy-export-meta">
						<div>
							<span class="synchy-export-meta__label"><?php esc_html_e('Current Version', 'synchy'); ?></span>
							<strong><?php echo esc_html(SYNCHY_VERSION); ?></strong>
						</div>
						<div>
							<span class="synchy-export-meta__label"><?php esc_html_e('Default Export Folder', 'synchy'); ?></span>
							<strong><?php echo esc_html((string) $export_options['output_directory']); ?></strong>
						</div>
						<div>
							<span class="synchy-export-meta__label"><?php esc_html_e('GitHub Repository', 'synchy'); ?></span>
							<strong>
								<?php if (!empty($github['html_url'])) : ?>
									<a href="<?php echo esc_url((string) $github['html_url']); ?>" target="_blank" rel="noreferrer noopener"><?php echo esc_html((string) $github['repository']); ?></a>
								<?php else : ?>
									<?php esc_html_e('Not configured', 'synchy'); ?>
								<?php endif; ?>
							</strong>
						</div>
						<div>
							<span class="synchy-export-meta__label"><?php esc_html_e('Release Asset', 'synchy'); ?></span>
							<strong><?php echo esc_html((string) ($github['asset_name'] ?? '')); ?></strong>
						</div>
						<div>
							<span class="synchy-export-meta__label"><?php esc_html_e('Update Branch', 'synchy'); ?></span>
							<strong><?php echo esc_html((string) ($github['branch'] ?? 'main')); ?></strong>
						</div>
						<div>
							<span class="synchy-export-meta__label"><?php esc_html_e('Latest Release', 'synchy'); ?></span>
							<strong>
								<?php if ($latest_version !== '' && $latest_release_url !== '') : ?>
									<a href="<?php echo esc_url($latest_release_url); ?>" target="_blank" rel="noreferrer noopener"><?php echo esc_html($latest_version); ?></a>
								<?php elseif ($latest_version !== '') : ?>
									<?php echo esc_html($latest_version); ?>
								<?php else : ?>
									<?php esc_html_e('Unavailable', 'synchy'); ?>
								<?php endif; ?>
							</strong>
						</div>
						<div>
							<span class="synchy-export-meta__label"><?php esc_html_e('Update Status', 'synchy'); ?></span>
							<strong>
								<?php
								if ($latest_release_error !== '') {
									esc_html_e('GitHub check failed', 'synchy');
								} elseif ($update_available) {
									printf(
										/* translators: %s: latest release version */
										esc_html__('Update available: v%s', 'synchy'),
										esc_html($latest_version)
									);
								} else {
									esc_html_e('Up to date', 'synchy');
								}
								?>
							</strong>
						</div>
					</div>
					<p>
						<a href="<?php echo esc_url($check_updates_url); ?>" class="button"><?php esc_html_e('Check for Updates', 'synchy'); ?></a>
						<?php if ($plugin_upgrade_url !== '') : ?>
							<a href="<?php echo esc_url($plugin_upgrade_url); ?>" class="button button-primary"><?php echo esc_html(sprintf(__('Update to v%s', 'synchy'), $latest_version)); ?></a>
						<?php endif; ?>
						<a href="<?php echo esc_url(self_admin_url('plugins.php')); ?>" class="button"><?php esc_html_e('Open Plugins', 'synchy'); ?></a>
					</p>
					<?php if ($latest_release_error !== '') : ?>
						<p class="synchy-field-note"><?php echo esc_html($latest_release_error); ?></p>
					<?php elseif ($update_available) : ?>
						<p class="synchy-field-note">
							<?php
							printf(
								/* translators: 1: current version, 2: latest version */
								esc_html__('Sentinel is on v%1$s and GitHub has v%2$s ready to install.', 'synchy'),
								esc_html(SYNCHY_VERSION),
								esc_html($latest_version)
							);
							?>
						</p>
					<?php else : ?>
						<p class="synchy-field-note"><?php esc_html_e('Use the manual check if you want to force WordPress to refresh Sentinel release data from GitHub right now.', 'synchy'); ?></p>
					<?php endif; ?>
				</div>

				<div class="synchy-panel synchy-panel--muted">
					<h2><?php esc_html_e('About Backup & Restore', 'synchy'); ?></h2>
					<p><?php esc_html_e('Backup & Restore is the freeSIEM Sentinel workflow for WordPress backups, restores, package delivery, and future incremental sync workflows.', 'synchy'); ?></p>
					<ul class="synchy-checklist">
						<li><?php esc_html_e('Export builds a portable archive plus installer package.', 'synchy'); ?></li>
						<li><?php esc_html_e('Import is the destination-side overwrite path for full package restores.', 'synchy'); ?></li>
							<li><?php esc_html_e('Sync is the separate work area for incremental post-push changes without another full backup/restore cycle.', 'synchy'); ?></li>
					</ul>
				</div>
			</div>

			<div class="synchy-grid synchy-grid--export">
				<div class="synchy-panel">
					<h2><?php esc_html_e('Current Direction', 'synchy'); ?></h2>
					<ul class="synchy-checklist">
						<li><?php esc_html_e('Keep full-package backup and restore dependable first.', 'synchy'); ?></li>
						<li><?php esc_html_e('Use GitHub Releases as the update source for installed Sentinel sites.', 'synchy'); ?></li>
						<li><?php esc_html_e('Move future live-site sync toward smaller incremental changes after an initial full push.', 'synchy'); ?></li>
					</ul>
				</div>

				<div class="synchy-panel synchy-panel--muted">
					<h2><?php esc_html_e('Next Plugin-Level Settings', 'synchy'); ?></h2>
					<p><?php esc_html_e('This screen is also the home for future global Backup & Restore settings, such as update behavior, default destinations, retention rules, and system-level diagnostics.', 'synchy'); ?></p>
				</div>
			</div>
		</div>
	</div>
	<?php
}

function synchy_render_page(string $page_slug): void
{
	if (!current_user_can('manage_options')) {
		return;
	}

	$pages = synchy_get_pages();
	$current = null;
	$export_page = null;

	foreach ($pages as $page) {
		if ($page['slug'] === $page_slug) {
			$current = $page;
		}

		if ($page['slug'] === 'synchy-export') {
			$export_page = $page;
		}
	}

	if ($current === null) {
		$current = $pages[0];
	}

	if ($export_page === null) {
		$export_page = $current;
	}

	if ($page_slug === SYNCHY_SLUG) {
		synchy_render_export_import_page($export_page);
		return;
	}

	if ($page_slug === 'synchy-export' || $page_slug === 'synchy-import') {
		// One page, two columns: Export (create a package) on the left, Import (restore a package)
		// on the right. Import kept as a working URL alias so old links/bookmarks still land here.
		synchy_render_export_import_page($export_page);
		return;
	}

	if ($page_slug === 'synchy-scheduled-backups') {
		synchy_render_schedule_page($current);
		return;
	}

	if ($page_slug === 'synchy-site-sync') {
		synchy_render_incremental_site_sync_page($current);
		return;
	}

	if ($page_slug === 'synchy-settings') {
		synchy_render_settings_page($current);
		return;
	}

	$cards = [
		__('Export on-demand backups', 'synchy'),
		__('Import and overwrite safely', 'synchy'),
		__('Scheduled backup runs', 'synchy'),
		__('Push full backups live', 'synchy'),
		__('Incremental site sync after the first push', 'synchy'),
	];
	?>
	<div class="wrap synchy-admin">
		<div class="synchy-shell">
			<div class="synchy-hero">
				<div>
					<p class="synchy-eyebrow"><?php esc_html_e('Plugin Template', 'synchy'); ?></p>
					<h1><?php echo esc_html($current['headline']); ?></h1>
					<p class="synchy-description"><?php echo esc_html($current['description']); ?></p>
				</div>
				<div class="synchy-status">
					<span class="synchy-status__dot" aria-hidden="true"></span>
					<?php esc_html_e('Coming soon', 'synchy'); ?>
				</div>
			</div>

			<div class="synchy-grid">
				<div class="synchy-panel">
					<h2><?php esc_html_e('Planned Scope', 'synchy'); ?></h2>
					<ul class="synchy-checklist">
						<?php foreach ($cards as $card) : ?>
							<li><?php echo esc_html($card); ?></li>
						<?php endforeach; ?>
					</ul>
				</div>

				<div class="synchy-panel synchy-panel--muted">
					<h2><?php esc_html_e('Next Step', 'synchy'); ?></h2>
					<p><?php esc_html_e('This screen is a placeholder for future Backup & Restore functionality. The export workflow is now the active build area.', 'synchy'); ?></p>
				</div>
			</div>
		</div>
	</div>
	<?php
}

add_action('admin_menu', function (): void {
	$pages = synchy_get_pages();
	$first = array_shift($pages);

	add_menu_page(
		__('Backup & Restore', 'synchy'),
		__('Backup & Restore', 'synchy'),
		'manage_options',
		$first['slug'],
		static function () use ($first): void {
			synchy_render_page($first['slug']);
		},
		'dashicons-backup',
		58
	);

	foreach ($pages as $page) {
		add_submenu_page(
			SYNCHY_SLUG,
			$page['title'],
			$page['menu_title'],
			'manage_options',
			$page['slug'],
			static function () use ($page): void {
				synchy_render_page($page['slug']);
			}
		);
	}

	// WordPress auto-adds a duplicate first submenu item that mirrors the top-level page.
	remove_submenu_page($first['slug'], $first['slug']);
});

add_action('wp_dashboard_setup', function (): void {
	if (!current_user_can('manage_options')) {
		return;
	}

	add_meta_box(
		'synchy_dashboard_widget',
		__('Backup & Restore', 'synchy'),
		'synchy_render_dashboard_widget',
		'dashboard',
		'side',
		'high'
	);
});

add_action('synchy_run_full_sync_worker_event', function (string $worker_token, string $profile_id = 'a'): void {
	synchy_run_full_sync_worker_by_token($worker_token, $profile_id);
}, 10, 2);

add_action('admin_init', function (): void {
	synchy_ensure_site_sync_options_not_autoloaded();

	register_setting(
		'synchy_export',
		SYNCHY_EXPORT_OPTIONS,
		[
			'type' => 'array',
			'sanitize_callback' => 'synchy_sanitize_export_options',
			'default' => synchy_get_export_defaults(),
		]
	);

	register_setting(
		'synchy_site_sync',
		SYNCHY_SITE_SYNC_OPTIONS,
		[
			'type' => 'array',
			'sanitize_callback' => 'synchy_sanitize_site_sync_options',
			'default' => synchy_get_site_sync_defaults(),
		]
	);
});

add_action('admin_post_synchy_save_site_sync_options', 'synchy_handle_save_site_sync_options');
add_action('admin_post_synchy_switch_site_sync_profile', 'synchy_handle_switch_site_sync_profile');
add_action('admin_post_synchy_save_site_role', function (): void {
	if (!current_user_can('manage_options')) {
		wp_die(esc_html__('You are not allowed to change the Site Role.', 'synchy'), 403);
	}

	check_admin_referer('synchy_save_site_role', 'synchy_site_role_nonce');

	$role = isset($_POST['synchy_site_role']) ? sanitize_key(wp_unslash((string) $_POST['synchy_site_role'])) : '';
	$role = array_key_exists($role, synchy_get_site_role_labels()) ? $role : '';

	update_option(SYNCHY_SITE_ROLE_OPTION, $role, true);
	// A human just explicitly chose a role on this site's own page -- including choosing "Not
	// set" again -- so it's locked from here on: no remote Test+Update+Preview from any source
	// site should ever be able to silently override this deliberate local choice again.
	update_option(SYNCHY_SITE_ROLE_LOCKED_OPTION, true, true);
	update_option(SYNCHY_SYNC_DISABLED_OPTION, !empty($_POST['synchy_sync_disabled']), true);

	$redirect = wp_get_referer();

	if (!$redirect) {
		$redirect = admin_url('admin.php?page=freesiem-synchy&tab=sync');
	}

	wp_safe_redirect(add_query_arg('settings-updated', 'true', remove_query_arg('settings-updated', $redirect)));
	exit;
});

add_action('wp_ajax_synchy_export_notify_autosave', function (): void {
	if (!current_user_can('manage_options')) {
		wp_send_json_error(['message' => __('You are not allowed to change Synchy export settings.', 'synchy')], 403);
	}

	check_ajax_referer('synchy_export_ajax', 'nonce');

	// Only these two keys are touched here -- reusing synchy_sanitize_export_options() would
	// require every other export setting to also be present in this request, and any missing
	// key would get silently reset to its default. This updates the saved option directly for
	// just the notify fields instead, leaving the rest of the export settings untouched.
	$options = synchy_get_export_options();
	$options['notify_email_enabled'] = empty($_POST['notify_email_enabled']) ? 0 : 1;
	$raw_email = isset($_POST['notify_email_address']) ? sanitize_email(wp_unslash((string) $_POST['notify_email_address'])) : '';
	$options['notify_email_address'] = is_email($raw_email) ? $raw_email : '';

	update_option(SYNCHY_EXPORT_OPTIONS, $options);

	wp_send_json_success(['message' => __('Saved.', 'synchy')]);
});

add_action('wp_ajax_synchy_start_export', function (): void {
	if (!current_user_can('manage_options')) {
		wp_send_json_error(['message' => __('You are not allowed to run Synchy exports.', 'synchy')], 403);
	}

	check_ajax_referer('synchy_export_ajax', 'nonce');

	$options = isset($_POST[SYNCHY_EXPORT_OPTIONS]) ? synchy_sanitize_export_options(wp_unslash($_POST[SYNCHY_EXPORT_OPTIONS])) : synchy_get_export_options();
	$job = synchy_start_export_job($options);

	if (is_wp_error($job)) {
		wp_send_json_error(['message' => $job->get_error_message()], 400);
	}

	wp_send_json_success(['job' => synchy_build_job_response($job)]);
});

add_action('wp_ajax_synchy_continue_export', function (): void {
	if (!current_user_can('manage_options')) {
		wp_send_json_error(['message' => __('You are not allowed to run Synchy exports.', 'synchy')], 403);
	}

	check_ajax_referer('synchy_export_ajax', 'nonce');

	$job_id = isset($_POST['job_id']) ? sanitize_text_field(wp_unslash((string) $_POST['job_id'])) : '';
	$job = synchy_get_export_job();

	if ($job === [] || $job_id === '' || $job_id !== (string) ($job['job_id'] ?? '')) {
		wp_send_json_error(['message' => __('Synchy could not find the requested export job.', 'synchy')], 404);
	}

	$job = synchy_process_export_job($job);

	wp_send_json_success(['job' => synchy_build_job_response($job)]);
});

add_action('wp_ajax_synchy_browse_export_directories', function (): void {
	if (!current_user_can('manage_options')) {
		wp_send_json_error(['message' => __('You are not allowed to browse Synchy export folders.', 'synchy')], 403);
	}

	check_ajax_referer('synchy_export_ajax', 'nonce');

	$path = isset($_POST['path']) ? sanitize_text_field(wp_unslash((string) $_POST['path'])) : '';
	wp_send_json_success(synchy_get_browse_payload($path));
});

add_action('wp_ajax_synchy_preview_sync_changes', function (): void {
	if (!current_user_can('manage_options')) {
		wp_send_json_error(['message' => __('You are not allowed to preview Synchy Sync changes.', 'synchy')], 403);
	}

	check_ajax_referer('synchy_sync_ajax', 'nonce');

	$options = isset($_POST[SYNCHY_SITE_SYNC_OPTIONS]) ? synchy_sanitize_site_sync_options(wp_unslash($_POST[SYNCHY_SITE_SYNC_OPTIONS])) : synchy_get_site_sync_options();
	$result = synchy_preview_sync_changes($options);

	if (is_wp_error($result)) {
		wp_send_json_error(['message' => $result->get_error_message()], 400);
	}

	wp_send_json_success([
		'preview' => $result,
		'scopeStatus' => synchy_get_sync_scope_status($options),
	]);
});

// On-demand only (never bundled into the regular preview above): re-derives the same database
// delta Preview already computed, but this time keeps the actual row content instead of
// discarding it after counting -- so the push-confirmation modal can show what's really in the
// row(s) about to be sent. Deliberately a separate, explicitly-requested call since formatting
// every pending row's content can be slow when there are a lot of them.
add_action('wp_ajax_synchy_inspect_sync_pending_rows', function (): void {
	if (!current_user_can('manage_options')) {
		wp_send_json_error(['message' => __('You are not allowed to inspect Synchy Sync data.', 'synchy')], 403);
	}

	check_ajax_referer('synchy_sync_ajax', 'nonce');

	$options = isset($_POST[SYNCHY_SITE_SYNC_OPTIONS]) ? synchy_sanitize_site_sync_options(wp_unslash($_POST[SYNCHY_SITE_SYNC_OPTIONS])) : synchy_get_site_sync_options();
	$validation = synchy_validate_site_sync_options($options);

	if (is_wp_error($validation)) {
		wp_send_json_error(['message' => $validation->get_error_message()], 400);
	}

	$force_full = synchy_should_force_full_sync($_POST);
	$selection = synchy_get_sync_preview_selection($_POST);
	$payload = synchy_prepare_sync_payload($options, $selection, $force_full);

	if (is_wp_error($payload)) {
		wp_send_json_error(['message' => $payload->get_error_message()], 400);
	}

	$db_delta = (array) ($payload['db_delta'] ?? []);

	wp_send_json_success([
		'totalRows' => (int) ($db_delta['total_rows'] ?? 0),
		'tables' => synchy_build_sync_pending_rows_preview((array) ($db_delta['tables'] ?? [])),
	]);
});

// Full machine-readable manifest of what a Push would send, for the "Export changes" button on
// the main page: every file (with scope + size), files that would be deleted on the destination,
// files excluded by protection rules, every DB row with untruncated raw values, and the post IDs
// that would be removed. Same payload derivation as Push/inspect, honoring the current checkbox
// selection. On-demand only; can be slow and large on big deltas.
add_action('wp_ajax_synchy_export_sync_pending_changes', function (): void {
	if (!current_user_can('manage_options')) {
		wp_send_json_error(['message' => __('You are not allowed to export Synchy Sync data.', 'synchy')], 403);
	}

	check_ajax_referer('synchy_sync_ajax', 'nonce');

	$options = isset($_POST[SYNCHY_SITE_SYNC_OPTIONS]) ? synchy_sanitize_site_sync_options(wp_unslash($_POST[SYNCHY_SITE_SYNC_OPTIONS])) : synchy_get_site_sync_options();
	$validation = synchy_validate_site_sync_options($options);

	if (is_wp_error($validation)) {
		wp_send_json_error(['message' => $validation->get_error_message()], 400);
	}

	$force_full = synchy_should_force_full_sync($_POST);
	$selection = synchy_get_sync_preview_selection($_POST);
	$payload = synchy_prepare_sync_payload($options, $selection, $force_full);

	if (is_wp_error($payload)) {
		wp_send_json_error(['message' => $payload->get_error_message()], 400);
	}

	$file_delta = (array) ($payload['file_delta'] ?? []);
	$db_delta = (array) ($payload['db_delta'] ?? []);
	$manifest = (array) ($payload['manifest'] ?? []);

	$files = [];

	foreach ((array) ($file_delta['files'] ?? []) as $file) {
		$files[] = [
			'path' => (string) ($file['archive_path'] ?? ''),
			'scope' => (string) ($file['scope_id'] ?? ''),
			'size' => (int) ($file['size'] ?? 0),
		];
	}

	$tables = [];

	foreach ((array) ($db_delta['tables'] ?? []) as $table => $data) {
		if (synchy_is_ajcore_protected_table((string) $table)) {
			continue;
		}

		$key_columns = (array) ($data['key_columns'] ?? []);
		$rows = [];

		foreach ((array) ($data['rows'] ?? []) as $row) {
			if (is_array($row)) {
				$rows[] = [
					'key' => synchy_get_sync_row_key($row, $key_columns),
					'values' => $row,
				];
			}
		}

		$tables[(string) $table] = [
			'scope' => (string) ($data['scope_id'] ?? ''),
			'keyColumns' => array_values($key_columns),
			'rowCount' => count($rows),
			'rows' => $rows,
		];
	}

	wp_send_json_success([
		'export' => [
			'generatedAt' => gmdate('c'),
			'source' => home_url('/'),
			'destination' => (string) ($options['destination_url'] ?? ''),
			'mode' => (string) ($manifest['mode'] ?? 'delta'),
			'scopes' => (array) ($manifest['scopes']['selectedLabels'] ?? []),
			'files' => [
				'updateCount' => count($files),
				'updateBytes' => (int) ($file_delta['bytes'] ?? 0),
				'update' => $files,
				'deleteOnDestination' => (array) ($manifest['files']['deletedPaths'] ?? []),
				'excludedCount' => (int) ($manifest['files']['excludedCount'] ?? 0),
				'excluded' => (array) ($manifest['files']['excludedPaths'] ?? []),
			],
			'database' => [
				'totalRows' => (int) ($db_delta['total_rows'] ?? 0),
				'tables' => $tables,
				// Only post deletions are tracked by Sync; option/meta/term row removals are not propagated.
				'deletePostIdsOnDestination' => (array) ($manifest['database']['deletedPostIds'] ?? []),
			],
		],
	]);
});

add_action('wp_ajax_synchy_test_sync_connection', function (): void {
	if (!current_user_can('manage_options')) {
		wp_send_json_error(['message' => __('You are not allowed to test Synchy Sync connections.', 'synchy')], 403);
	}

	check_ajax_referer('synchy_sync_ajax', 'nonce');

	$options = isset($_POST[SYNCHY_SITE_SYNC_OPTIONS]) ? synchy_save_site_sync_options(wp_unslash($_POST[SYNCHY_SITE_SYNC_OPTIONS])) : synchy_get_site_sync_options();
	$result = synchy_test_site_sync_connection($options);

	if (is_wp_error($result)) {
		synchy_store_sync_connection_error($options, $result->get_error_message());
		wp_send_json_error(['message' => $result->get_error_message()], 400);
	}

	synchy_store_sync_connection_success($options, $result);
	wp_send_json_success([
		'remoteSite' => $result,
		'localSiteVersion' => synchy_get_site_sync_version(),
	]);
});

add_action('wp_ajax_synchy_override_site_sync_version', function (): void {
	if (!current_user_can('manage_options')) {
		wp_send_json_error(['message' => __('You are not allowed to override the Synchy site version.', 'synchy')], 403);
	}

	check_ajax_referer('synchy_sync_ajax', 'nonce');

	$raw_version = isset($_POST['version']) ? sanitize_text_field(wp_unslash((string) $_POST['version'])) : '';
	$result = synchy_override_site_sync_version($raw_version);

	if (is_wp_error($result)) {
		wp_send_json_error(['message' => $result->get_error_message()], 400);
	}

	wp_send_json_success([
		'localSiteVersion' => $result,
		'message' => sprintf(
			/* translators: %s: new site version, e.g. 1.0.1 */
			__('Local site version set to v%s.', 'synchy'),
			synchy_site_sync_version_string($result)
		),
	]);
});

add_action('wp_ajax_synchy_update_remote_synchy', function (): void {
	if (!current_user_can('manage_options')) {
		wp_send_json_error(['message' => __('You are not allowed to update Synchy on the destination site.', 'synchy')], 403);
	}

	check_ajax_referer('synchy_sync_ajax', 'nonce');

	$options = isset($_POST[SYNCHY_SITE_SYNC_OPTIONS]) ? synchy_sanitize_site_sync_options(wp_unslash($_POST[SYNCHY_SITE_SYNC_OPTIONS])) : synchy_get_site_sync_options();
	$result = synchy_update_remote_synchy($options);

	if (is_wp_error($result)) {
		wp_send_json_error(['message' => $result->get_error_message()], 400);
	}

	$remote_site = synchy_test_site_sync_connection($options);

	if (!is_wp_error($remote_site)) {
		synchy_store_sync_connection_success($options, $remote_site);
	}

	// A successful Test + Update + Preview is exactly the moment both sides of this connection
	// are confirmed and known: this site is the one initiating a push (QA/Staging), the other end
	// is the one receiving it (Live/Production). Neither side is touched if it's locked -- see
	// synchy_maybe_auto_set_site_role() / the site-role REST route.
	synchy_maybe_auto_set_site_role('qa');
	$remote_role_result = synchy_try_set_remote_site_role($options, 'live');
	$remote_role_locked = is_wp_error($remote_role_result) && $remote_role_result->get_error_code() === 'synchy_site_role_locked';

	wp_send_json_success([
		'message' => (string) ($result['message'] ?? __('Synchy updated the destination plugin successfully.', 'synchy')),
		'remoteSite' => is_wp_error($remote_site) ? [] : $remote_site,
		'remoteRoleLocked' => $remote_role_locked,
		'remoteRoleMessage' => $remote_role_locked ? $remote_role_result->get_error_message() : '',
	]);
});

// --- Purge & Sync (Beta) -----------------------------------------------------------------
// Every step below re-checks capability + nonce independently, even though they're only ever
// called in sequence from the wizard -- each one is destructive-adjacent enough that it must
// stand on its own if called directly.

add_action('wp_ajax_synchy_purge_backup_start', function (): void {
	if (!current_user_can('manage_options')) {
		wp_send_json_error(['message' => __('You are not allowed to run a Synchy backup.', 'synchy')], 403);
	}

	check_ajax_referer('synchy_sync_ajax', 'nonce');

	$options = synchy_get_site_sync_options();
	$result = synchy_purge_start_remote_backup($options);

	if (is_wp_error($result)) {
		wp_send_json_error(['message' => $result->get_error_message()], 400);
	}

	wp_send_json_success(['job' => $result['job'] ?? []]);
});

add_action('wp_ajax_synchy_purge_backup_continue', function (): void {
	if (!current_user_can('manage_options')) {
		wp_send_json_error(['message' => __('You are not allowed to run a Synchy backup.', 'synchy')], 403);
	}

	check_ajax_referer('synchy_sync_ajax', 'nonce');

	$job_id = isset($_POST['job_id']) ? sanitize_text_field(wp_unslash((string) $_POST['job_id'])) : '';

	if ($job_id === '') {
		wp_send_json_error(['message' => __('Missing backup job id.', 'synchy')], 400);
	}

	$options = synchy_get_site_sync_options();
	$result = synchy_purge_continue_remote_backup($options, $job_id);

	if (is_wp_error($result)) {
		wp_send_json_error(['message' => $result->get_error_message()], 400);
	}

	wp_send_json_success([
		'job' => $result['job'] ?? [],
		'downloadUrl' => (string) ($result['downloadUrl'] ?? ''),
	]);
});

add_action('wp_ajax_synchy_purge_preview', function (): void {
	if (!current_user_can('manage_options')) {
		wp_send_json_error(['message' => __('You are not allowed to preview a Synchy Purge.', 'synchy')], 403);
	}

	check_ajax_referer('synchy_sync_ajax', 'nonce');

	$options = synchy_get_site_sync_options();

	if (!synchy_purge_backup_is_recent($options)) {
		wp_send_json_error(['message' => __('No recent backup found. Run the backup step again before previewing a Purge.', 'synchy')], 409);
	}

	$scopes = array_values(array_intersect(
		(array) ($_POST['scopes'] ?? []),
		['posts', 'pages', 'pluginFolders']
	));

	if ($scopes === []) {
		wp_send_json_error(['message' => __('Select at least one Purge scope.', 'synchy')], 400);
	}

	$diff = synchy_build_purge_diff($options, $scopes);

	if (is_wp_error($diff)) {
		wp_send_json_error(['message' => $diff->get_error_message()], 400);
	}

	wp_send_json_success(['diff' => $diff]);
});

add_action('wp_ajax_synchy_purge_execute', function (): void {
	if (!current_user_can('manage_options')) {
		wp_send_json_error(['message' => __('You are not allowed to run a Synchy Purge.', 'synchy')], 403);
	}

	check_ajax_referer('synchy_sync_ajax', 'nonce');

	$confirm_text = isset($_POST['confirm_text']) ? sanitize_text_field(wp_unslash((string) $_POST['confirm_text'])) : '';

	if (strtoupper(trim($confirm_text)) !== 'PURGE') {
		wp_send_json_error(['message' => __('Type PURGE exactly to confirm.', 'synchy')], 400);
	}

	$options = synchy_get_site_sync_options();

	if (!synchy_purge_backup_is_recent($options)) {
		wp_send_json_error(['message' => __('No recent backup found. Start over from the backup step before Purge can run.', 'synchy')], 409);
	}

	$scopes = array_values(array_intersect(
		(array) ($_POST['scopes'] ?? []),
		['posts', 'pages', 'pluginFolders']
	));

	if ($scopes === []) {
		wp_send_json_error(['message' => __('Select at least one Purge scope.', 'synchy')], 400);
	}

	// Recomputed fresh right here, never trusting whatever the dry-run step showed the browser --
	// the list that actually gets deleted is always this request's own diff, not a stale one.
	$diff = synchy_build_purge_diff($options, $scopes);

	if (is_wp_error($diff)) {
		wp_send_json_error(['message' => $diff->get_error_message()], 400);
	}

	$result = synchy_site_sync_remote_request(
		$options,
		'purge/execute',
		'POST',
		[
			'timeout' => 60,
			'body' => [
				'postIds' => $diff['posts'],
				'pageIds' => $diff['pages'],
				'pluginFolders' => $diff['pluginFolders'],
			],
		]
	);

	if (is_wp_error($result)) {
		wp_send_json_error(['message' => $result->get_error_message()], 400);
	}

	wp_send_json_success(['result' => $result]);
});

add_action('wp_ajax_synchy_mark_sync_baseline_complete', function (): void {
	if (!current_user_can('manage_options')) {
		wp_send_json_error(['message' => __('You are not allowed to mark a Synchy Sync baseline.', 'synchy')], 403);
	}

	check_ajax_referer('synchy_sync_ajax', 'nonce');

	$options = isset($_POST[SYNCHY_SITE_SYNC_OPTIONS]) ? synchy_sanitize_site_sync_options(wp_unslash($_POST[SYNCHY_SITE_SYNC_OPTIONS])) : synchy_get_site_sync_options();
	$result = synchy_mark_sync_baseline_complete($options);

	if (is_wp_error($result)) {
		wp_send_json_error(['message' => $result->get_error_message()], 400);
	}

	wp_send_json_success([
		'status' => (array) ($result['status'] ?? []),
		'scopeStatus' => synchy_get_sync_scope_status($options),
	]);
});

add_action('wp_ajax_synchy_get_sync_job_status', function (): void {
	if (!current_user_can('manage_options')) {
		wp_send_json_error(['message' => __('You are not allowed to view Synchy Sync status.', 'synchy')], 403);
	}

	check_ajax_referer('synchy_sync_ajax', 'nonce');

	wp_send_json_success([
		'status' => synchy_get_sync_status(),
		'job' => synchy_build_sync_job_response(synchy_get_visible_sync_job()),
		// Without this the page keeps the "pending baseline" list it loaded with, so a finished
		// baseline/Full Sync still showed "Start Baseline" until the page was reloaded.
		'scopeStatus' => synchy_get_sync_scope_status(synchy_get_site_sync_options()),
	]);
});

add_action('wp_ajax_synchy_continue_full_sync', function (): void {
	if (!current_user_can('manage_options')) {
		wp_send_json_error(['message' => __('You are not allowed to continue a Synchy full Sync.', 'synchy')], 403);
	}

	check_ajax_referer('synchy_sync_ajax', 'nonce');

	$options = isset($_POST[SYNCHY_SITE_SYNC_OPTIONS]) ? synchy_sanitize_site_sync_options(wp_unslash($_POST[SYNCHY_SITE_SYNC_OPTIONS])) : synchy_get_site_sync_options();
	$result = synchy_continue_full_sync_job($options);

	if (is_wp_error($result)) {
		wp_send_json_error(['message' => $result->get_error_message()], 400);
	}

	wp_send_json_success([
		'status' => synchy_get_sync_status(),
		'job' => synchy_build_sync_job_response(synchy_get_sync_job()),
		'scopeStatus' => synchy_get_sync_scope_status($options),
	]);
});

add_action('wp_ajax_synchy_run_full_sync_worker', function (): void {
	$token = isset($_POST['token']) ? sanitize_text_field(wp_unslash((string) $_POST['token'])) : '';
	$profile_id = isset($_POST['profile_id']) ? sanitize_key(wp_unslash((string) $_POST['profile_id'])) : '';
	$result = synchy_run_full_sync_worker_by_token($token, $profile_id);

	if (is_wp_error($result)) {
		wp_send_json_error(['message' => $result->get_error_message()], 400);
	}

	wp_send_json_success(['job' => synchy_build_sync_job_response(is_array($result) ? $result : synchy_get_sync_job())]);
});

add_action('wp_ajax_nopriv_synchy_run_full_sync_worker', function (): void {
	$token = isset($_POST['token']) ? sanitize_text_field(wp_unslash((string) $_POST['token'])) : '';
	$profile_id = isset($_POST['profile_id']) ? sanitize_key(wp_unslash((string) $_POST['profile_id'])) : '';
	$result = synchy_run_full_sync_worker_by_token($token, $profile_id);

	if (is_wp_error($result)) {
		wp_send_json_error(['message' => $result->get_error_message()], 400);
	}

	wp_send_json_success(['job' => synchy_build_sync_job_response(is_array($result) ? $result : synchy_get_sync_job())]);
});

add_action('wp_ajax_synchy_pause_full_sync', function (): void {
	if (!current_user_can('manage_options')) {
		wp_send_json_error(['message' => __('You are not allowed to pause a Synchy full Sync.', 'synchy')], 403);
	}

	check_ajax_referer('synchy_sync_ajax', 'nonce');

	$result = synchy_pause_full_sync_job();

	if (is_wp_error($result)) {
		wp_send_json_error(['message' => $result->get_error_message()], 400);
	}

	wp_send_json_success([
		'job' => synchy_build_sync_job_response($result),
	]);
});

add_action('wp_ajax_synchy_resume_full_sync', function (): void {
	if (!current_user_can('manage_options')) {
		wp_send_json_error(['message' => __('You are not allowed to resume a Synchy full Sync.', 'synchy')], 403);
	}

	check_ajax_referer('synchy_sync_ajax', 'nonce');

	$options = isset($_POST[SYNCHY_SITE_SYNC_OPTIONS]) ? synchy_sanitize_site_sync_options(wp_unslash($_POST[SYNCHY_SITE_SYNC_OPTIONS])) : synchy_get_site_sync_options();
	$result = synchy_resume_full_sync_job($options);

	if (is_wp_error($result)) {
		wp_send_json_error(['message' => $result->get_error_message()], 400);
	}

	wp_send_json_success([
		'status' => synchy_get_sync_status(),
		'job' => synchy_build_sync_job_response(synchy_get_sync_job()),
		'scopeStatus' => synchy_get_sync_scope_status($options),
	]);
});

add_action('wp_ajax_synchy_reset_sync_state', function (): void {
	if (!current_user_can('manage_options')) {
		wp_send_json_error(['message' => __('You are not allowed to reset Synchy Sync state.', 'synchy')], 403);
	}

	check_ajax_referer('synchy_sync_ajax', 'nonce');

	synchy_reset_sync_state();
	$options = isset($_POST[SYNCHY_SITE_SYNC_OPTIONS]) ? synchy_sanitize_site_sync_options(wp_unslash($_POST[SYNCHY_SITE_SYNC_OPTIONS])) : synchy_get_site_sync_options();

	wp_send_json_success([
		'status' => [
			'status' => 'idle',
			'message' => __('Sync state reset. Run Full Sync to start fresh.', 'synchy'),
		],
		'job' => synchy_build_sync_job_response([]),
		'scopeStatus' => synchy_get_sync_scope_status($options),
		'message' => __('Sync state reset. Run Full Sync to start fresh.', 'synchy'),
	]);
});

add_action('wp_ajax_synchy_run_sync_changes', function (): void {
	if (!current_user_can('manage_options')) {
		wp_send_json_error(['message' => __('You are not allowed to run Synchy Sync changes.', 'synchy')], 403);
	}

	check_ajax_referer('synchy_sync_ajax', 'nonce');

	$options = isset($_POST[SYNCHY_SITE_SYNC_OPTIONS]) ? synchy_sanitize_site_sync_options(wp_unslash($_POST[SYNCHY_SITE_SYNC_OPTIONS])) : synchy_get_site_sync_options();
	$result = synchy_run_sync_changes($options);

	if (is_wp_error($result)) {
		wp_send_json_error(['message' => $result->get_error_message()], 400);
	}

	wp_send_json_success([
		'status' => $result,
		'job' => synchy_build_sync_job_response(synchy_get_sync_job()),
		'scopeStatus' => synchy_get_sync_scope_status($options),
	]);
});

add_action('admin_post_synchy_download_export', function (): void {
	if (!current_user_can('manage_options')) {
		wp_die(esc_html__('You are not allowed to download Synchy exports.', 'synchy'));
	}

	$package_id = isset($_GET['package']) ? sanitize_text_field(wp_unslash((string) $_GET['package'])) : '';
	$artifact = isset($_GET['artifact']) ? sanitize_text_field(wp_unslash((string) $_GET['artifact'])) : '';
	$allowed = ['bundle', 'archive', 'installer', 'manifest'];

	if ($package_id === '' || !in_array($artifact, $allowed, true)) {
		wp_die(esc_html__('The requested Synchy export file is invalid.', 'synchy'));
	}

	check_admin_referer('synchy_download_export_' . $package_id . '_' . $artifact);

	$export = synchy_find_export_history_item($package_id);

	if ($export === []) {
		wp_die(esc_html__('That export is no longer available through Synchy.', 'synchy'));
	}

	if ($artifact === 'bundle') {
		$artifact_meta = synchy_ensure_export_download_bundle($export);

		if (is_wp_error($artifact_meta)) {
			wp_die(esc_html($artifact_meta->get_error_message()));
		}
	} else {
		$artifact_meta = $export['artifacts'][$artifact] ?? null;
	}

	if (!is_array($artifact_meta) || empty($artifact_meta['path']) || !is_readable((string) $artifact_meta['path'])) {
		wp_die(esc_html(sprintf(
			/* translators: %s: file path */
			__('The requested export file could not be found. Expected it at: %s. Re-run the export, or use a different file from the list.', 'synchy'),
			wp_normalize_path((string) ($artifact_meta['path'] ?? '(unknown)'))
		)));
	}

	$file_path = wp_normalize_path((string) $artifact_meta['path']);
	$filename = basename($file_path);
	$mime = match ($artifact) {
		'bundle' => 'application/zip',
		'archive' => 'application/zip',
		'manifest' => 'application/json',
		default => 'application/x-httpd-php',
	};

	synchy_stream_download($file_path, $filename, $mime);
});

add_action('admin_post_synchy_purge_download', function (): void {
	if (!current_user_can('manage_options')) {
		wp_die(esc_html__('You are not allowed to download Synchy exports.', 'synchy'));
	}

	$token = isset($_GET['token']) ? sanitize_text_field(wp_unslash((string) $_GET['token'])) : '';
	$data = $token === '' ? false : get_transient('synchy_purge_dl_' . $token);

	if (!is_array($data)) {
		wp_die(esc_html__('This download link has expired. Run the backup step again from the Purge wizard.', 'synchy'));
	}

	$package_id = (string) ($data['package_id'] ?? '');
	$artifact = (string) ($data['artifact'] ?? '');
	$export = synchy_find_export_history_item($package_id);

	if ($export === []) {
		wp_die(esc_html__('That export is no longer available through Synchy.', 'synchy'));
	}

	$artifact_meta = $artifact === 'bundle'
		? synchy_ensure_export_download_bundle($export)
		: ($export['artifacts'][$artifact] ?? null);

	if (is_wp_error($artifact_meta)) {
		wp_die(esc_html($artifact_meta->get_error_message()));
	}

	if (!is_array($artifact_meta) || empty($artifact_meta['path']) || !is_readable((string) $artifact_meta['path'])) {
		wp_die(esc_html__('The requested Synchy export file could not be found.', 'synchy'));
	}

	$file_path = wp_normalize_path((string) $artifact_meta['path']);
	$filename = basename($file_path);
	$mime = match ($artifact) {
		'bundle', 'archive' => 'application/zip',
		'manifest' => 'application/json',
		default => 'application/x-httpd-php',
	};

	// One-time link -- delete the token immediately so it can't be reused or shared.
	delete_transient('synchy_purge_dl_' . $token);

	synchy_stream_download($file_path, $filename, $mime);
});

add_action('admin_post_synchy_delete_export', function (): void {
	if (!current_user_can('manage_options')) {
		wp_die(esc_html__('You are not allowed to delete Synchy exports.', 'synchy'));
	}

	$package_source = $_POST['package'] ?? ($_GET['package'] ?? '');
	$page_source = $_POST['page'] ?? ($_GET['page'] ?? 'synchy-export');
	$package_id = sanitize_text_field(wp_unslash((string) $package_source));
	$page = sanitize_key(wp_unslash((string) $page_source));
	$allowed_pages = ['synchy-export', 'synchy-import'];

	if (!in_array($page, $allowed_pages, true)) {
		$page = 'synchy-export';
	}

	if ($package_id === '') {
		synchy_set_notice('error', __('The Synchy export to delete was not specified.', 'synchy'));
		wp_safe_redirect(admin_url('admin.php?page=' . $page));
		exit;
	}

	check_admin_referer('synchy_delete_export_' . $package_id);

	$deleted = synchy_delete_export_history_item($package_id);

	if (is_wp_error($deleted)) {
		synchy_set_notice('error', $deleted->get_error_message());
	} else {
		synchy_set_notice(
			'success',
			sprintf(
				/* translators: %s: export package name */
				__('Deleted Synchy export %s.', 'synchy'),
				$deleted['package_name']
			)
		);
	}

	wp_safe_redirect(admin_url('admin.php?page=' . $page));
	exit;
});

add_action('admin_post_synchy_stage_import_package', function (): void {
	if (!current_user_can('manage_options')) {
		wp_die(esc_html__('You are not allowed to stage Synchy import packages.', 'synchy'));
	}

	check_admin_referer('synchy_stage_import_package');

	$result = synchy_handle_manual_import_upload();

	if (is_wp_error($result)) {
		$error_data = $result->get_error_data();
		synchy_set_import_result([
			'status' => 'error',
			'message' => $result->get_error_message(),
			'rootPath' => synchy_get_site_root_path(),
			'step' => is_array($error_data) ? (string) ($error_data['step'] ?? '') : '',
			'completedSteps' => is_array($error_data) ? array_values(array_filter((array) ($error_data['completedSteps'] ?? []), 'is_string')) : [],
			'at' => gmdate('c'),
		]);
		synchy_set_notice('error', $result->get_error_message());
		wp_safe_redirect(admin_url('admin.php?page=synchy-import'));
		exit;
	}

	$result['at'] = gmdate('c');
	synchy_set_import_result($result);

	$notice_type = (string) ($result['status'] ?? '') === 'ready' ? 'success' : 'error';
	synchy_set_notice($notice_type, (string) ($result['message'] ?? __('Synchy processed the uploaded import package.', 'synchy')));

	wp_safe_redirect(admin_url('admin.php?page=synchy-import'));
	exit;
});

add_action('rest_api_init', function (): void {
	$permission = static function () {
		if (current_user_can('manage_options')) {
			return true;
		}

		return new WP_Error(
			'synchy_rest_forbidden',
			__('You are not allowed to access this Synchy receiver endpoint.', 'synchy'),
			['status' => rest_authorization_required_code()]
		);
	};

	$sync_permission = static function () {
		if (current_user_can('manage_options')) {
			return true;
		}

		return new WP_Error(
			'synchy_sync_rest_forbidden',
			__('You are not allowed to access Synchy Sync endpoints.', 'synchy'),
			['status' => rest_authorization_required_code()]
		);
	};

	register_rest_route(
		'synchy/v1',
		'/sync/mirror',
		[
			'methods' => 'POST',
			'callback' => static function (WP_REST_Request $request) {
				if (synchy_is_sync_disabled()) {
					return new WP_Error('synchy_sync_disabled', __('Incoming Sync is disabled on this site.', 'synchy'), ['status' => 403]);
				}

				$params = $request->get_json_params();

				$apply = !empty($params['apply']);

				if (is_array($params['source_post_ids'] ?? null)) {
					$mirrored = synchy_apply_sync_post_mirror($params['source_post_ids'], $apply);

					return is_wp_error($mirrored) ? $mirrored : rest_ensure_response(['success' => true, 'applied' => $apply] + $mirrored);
				}

				$deleted = synchy_apply_sync_postmeta_mirror(is_array($params['post_keys'] ?? null) ? $params['post_keys'] : [], $apply);
				$deleted_links = is_array($params['term_links'] ?? null) ? synchy_apply_sync_term_relationship_mirror($params['term_links'], $apply) : 0;

				return rest_ensure_response(['success' => true, 'applied' => $apply, 'metaRows' => $deleted, 'termLinks' => $deleted_links]);
			},
			'permission_callback' => $sync_permission,
		]
	);

	register_rest_route(
		'syncy/v1',
		'/sync',
		[
			'methods' => 'POST',
			'callback' => 'synchy_handle_remote_sync_request',
			'permission_callback' => $sync_permission,
		]
	);

	register_rest_route(
		'synchy/v1',
		'/push/ping',
		[
			'methods' => 'GET',
			'callback' => static function () {
				$user = wp_get_current_user();

				return rest_ensure_response(
					[
						'name' => get_bloginfo('name'),
						'siteUrl' => home_url('/'),
						'pluginVersion' => synchy_get_display_version(),
						'siteVersion' => synchy_get_site_sync_version(),
						'wordpressVersion' => get_bloginfo('version'),
						'authenticatedAs' => $user instanceof WP_User ? (string) $user->user_login : '',
						'receiverMode' => 'root_installer_package_upload',
					]
				);
			},
			'permission_callback' => $permission,
		]
	);

	register_rest_route(
		'synchy/v1',
		'/site-role',
		[
			'methods' => 'POST',
			'callback' => static function (WP_REST_Request $request) {
				$requested_role = sanitize_key((string) $request->get_param('role'));

				if (!array_key_exists($requested_role, synchy_get_site_role_labels()) || $requested_role === '') {
					return new WP_Error('synchy_site_role_invalid', __('Synchy received an invalid site role.', 'synchy'), ['status' => 400]);
				}

				if (synchy_is_site_role_locked()) {
					return new WP_Error(
						'synchy_site_role_locked',
						__('This site\'s role was set manually on its own Sync page and is locked -- it cannot be changed remotely.', 'synchy'),
						['status' => 409]
					);
				}

				update_option(SYNCHY_SITE_ROLE_OPTION, $requested_role, true);

				return rest_ensure_response(['success' => true, 'role' => $requested_role]);
			},
			'permission_callback' => $permission,
		]
	);

	register_rest_route(
		'synchy/v1',
		'/purge/inventory',
		[
			'methods' => 'GET',
			'callback' => static function () {
				return rest_ensure_response(synchy_build_site_purge_inventory());
			},
			'permission_callback' => $permission,
		]
	);

	register_rest_route(
		'synchy/v1',
		'/purge/backup/start',
		[
			'methods' => 'POST',
			'callback' => static function () {
				$job = synchy_start_export_job(synchy_get_export_options(), true);

				if (is_wp_error($job)) {
					return $job;
				}

				return rest_ensure_response(['job' => synchy_build_job_response($job)]);
			},
			'permission_callback' => $permission,
		]
	);

	register_rest_route(
		'synchy/v1',
		'/purge/backup/continue',
		[
			'methods' => 'POST',
			'callback' => static function (WP_REST_Request $request) {
				$job_id = sanitize_text_field((string) $request->get_param('job_id'));
				$job = synchy_get_export_job();

				if ($job === [] || $job_id === '' || $job_id !== (string) ($job['job_id'] ?? '')) {
					return new WP_Error('synchy_purge_backup_job_missing', __('Synchy could not find the destination backup job.', 'synchy'), ['status' => 404]);
				}

				// A client timing out and retrying does not mean the previous call stopped running
				// server-side (synchy_process_export_job() sets ignore_user_abort(true) precisely
				// so a slow phase keeps going) -- without this lock, a retry racing an still-running
				// call corrupts the job by advancing the same state machine from two places at once.
				// Confirmed happening in practice before this lock existed. A locked retry just
				// reports the job's current state instead of triggering a second transition.
				$lock_key = 'synchy_purge_backup_lock_' . $job_id;

				if (get_transient($lock_key)) {
					return rest_ensure_response(['job' => synchy_build_job_response($job)]);
				}

				set_transient($lock_key, 1, 5 * MINUTE_IN_SECONDS);

				try {
					$job = synchy_process_export_job($job);
				} finally {
					delete_transient($lock_key);
				}

				$response = ['job' => synchy_build_job_response($job)];

				if (($job['status'] ?? '') === 'complete') {
					$response['downloadUrl'] = synchy_get_purge_backup_download_token((string) ($job['package_id'] ?? ''), 'bundle');
				}

				return rest_ensure_response($response);
			},
			'permission_callback' => $permission,
		]
	);

	register_rest_route(
		'synchy/v1',
		'/purge/execute',
		[
			'methods' => 'POST',
			'callback' => static function (WP_REST_Request $request) {
				if (synchy_is_sync_disabled()) {
					return new WP_Error(
						'synchy_sync_disabled',
						__('Incoming Sync is disabled on this site. Turn it off in the "This site is" panel to allow it.', 'synchy'),
						['status' => 403]
					);
				}

				$post_ids = array_map('intval', (array) $request->get_param('postIds'));
				$page_ids = array_map('intval', (array) $request->get_param('pageIds'));
				$plugin_folders = array_map('sanitize_file_name', (array) $request->get_param('pluginFolders'));

				$result = synchy_apply_site_purge($post_ids, $page_ids, $plugin_folders);
				$purge_user = wp_get_current_user();
				synchy_record_sync_receive_history_entry([
					'sourceUrl' => '',
					'updatedBy' => $purge_user instanceof WP_User ? (string) $purge_user->user_login : '',
					'mode' => 'purge',
					'filesSynced' => 0,
					'dbRowsSynced' => 0,
					'deletedFiles' => count((array) $result['deletedPluginFolders']),
					'deletedPosts' => (int) $result['deletedPosts'] + (int) $result['deletedPages'],
				]);

				return rest_ensure_response($result);
			},
			'permission_callback' => $permission,
		]
	);

	register_rest_route(
		'synchy/v1',
		'/push/status',
		[
			'methods' => 'GET',
			'callback' => static function () {
				return rest_ensure_response(
					[
						'status' => synchy_get_sync_status(),
						'siteVersion' => synchy_get_site_sync_version(),
					]
				);
			},
			'permission_callback' => $permission,
		]
	);

	register_rest_route(
		'synchy/v1',
		'/plugin/update-self',
		[
			'methods' => 'POST',
			'callback' => static function (WP_REST_Request $request) {
				if (synchy_is_sync_disabled()) {
					return new WP_Error(
						'synchy_sync_disabled',
						__('Incoming Sync is disabled on this site. Turn it off in the "This site is" panel to allow it.', 'synchy'),
						['status' => 403]
					);
				}

				$body = $request->get_body();

				if ($body === '') {
					return new WP_Error('synchy_self_update_empty', __('Synchy received an empty destination plugin update package.', 'synchy'), ['status' => 400]);
				}

				$temp_dir = synchy_prepare_sync_temp_dir('plugin-self-update-upload');

				if (is_wp_error($temp_dir)) {
					return $temp_dir;
				}

				try {
					$filename = sanitize_file_name((string) $request->get_header('X-Synchy-Filename'));

					if ($filename === '') {
						$filename = 'synchy.zip';
					}

					$zip_path = wp_normalize_path(trailingslashit($temp_dir) . $filename);

					if (file_put_contents($zip_path, $body) === false) {
						return new WP_Error('synchy_self_update_write_failed', __('Synchy could not save the destination plugin update package.', 'synchy'), ['status' => 500]);
					}

					$result = synchy_apply_self_update_package($zip_path);

					if (is_wp_error($result)) {
						return $result;
					}

					return rest_ensure_response([
						'success' => true,
						'message' => __('Sentinel updated the destination plugin files successfully.', 'synchy'),
						'pluginVersion' => synchy_get_display_version(),
					]);
				} finally {
					if (is_dir($temp_dir)) {
						synchy_rrmdir($temp_dir);
					}
				}
			},
			'permission_callback' => $permission,
		]
	);

});

add_action('admin_enqueue_scripts', function (string $hook_suffix): void {
	$is_synchy_screen = strpos($hook_suffix, 'synchy') !== false;
	$is_dashboard_screen = $hook_suffix === 'index.php';

	if (!$is_synchy_screen && !$is_dashboard_screen) {
		return;
	}

	$style_path = plugin_dir_path(__FILE__) . 'assets/admin.css';

	if (file_exists($style_path)) {
		wp_enqueue_style(
			'synchy-admin',
			plugin_dir_url(__FILE__) . 'assets/admin.css',
			[],
			(string) filemtime($style_path)
		);
	}

	if ($is_dashboard_screen) {
		return;
	}

	$page = isset($_GET['page']) ? sanitize_key((string) $_GET['page']) : '';

	if ($page === 'synchy-site-sync') {
		$sync_script_path = plugin_dir_path(__FILE__) . 'assets/sync.js';

		if (!file_exists($sync_script_path)) {
			return;
		}

		wp_enqueue_script(
			'synchy-sync',
			plugin_dir_url(__FILE__) . 'assets/sync.js',
			[],
			(string) filemtime($sync_script_path),
			true
		);

		wp_localize_script(
			'synchy-sync',
			'synchySyncConfig',
			[
				'ajaxUrl' => admin_url('admin-ajax.php'),
				'nonce' => wp_create_nonce('synchy_sync_ajax'),
				'localPluginVersion' => synchy_get_display_version(),
				'localSiteVersion' => synchy_get_site_sync_version(),
				'currentJob' => synchy_build_sync_job_response(synchy_get_visible_sync_job()),
				'currentStatus' => synchy_get_sync_status(),
				'connectionState' => synchy_get_current_sync_connection_state(synchy_get_site_sync_options()),
				'defaultStages' => synchy_get_sync_stage_items([]),
				'scopeStatus' => synchy_get_sync_scope_status(synchy_get_site_sync_options()),
				'strings' => [
					'connectionReady' => __('Connection ready', 'synchy'),
					'connectionError' => __('Connection failed', 'synchy'),
					'connected' => __('Connected', 'synchy'),
					'failed' => __('Failed', 'synchy'),
					'needsRetest' => __('Needs retest', 'synchy'),
					'notChecked' => __('Not checked', 'synchy'),
					'incomplete' => __('Incomplete', 'synchy'),
					'previewReady' => __('Preview ready', 'synchy'),
					'previewError' => __('Preview failed', 'synchy'),
					'startBaseline' => __('Start Baseline', 'synchy'),
					'startFullSync' => __('Run Full Sync', 'synchy'),
					'pushChanges' => __('Push', 'synchy'),
					'fullSync' => __('Full Sync', 'synchy'),
					'pauseSync' => __('Pause Sync', 'synchy'),
					'resumeSync' => __('Resume Sync', 'synchy'),
					'resetSync' => __('Cancel', 'synchy'),
					'markManualBaseline' => __('Set Baseline', 'synchy'),
					'confirmResetSync' => __('Cancel the saved Sync job and clear local Sync baseline state? This does not change the destination site.', 'synchy'),
					'resetComplete' => __('Sync state reset. Run Full Sync to start fresh.', 'synchy'),
					'preparingPreview' => __('Preparing preview...', 'synchy'),
					'preparingFullPreview' => __('Preparing full Sync preview...', 'synchy'),
					'syncingAction' => __('Syncing...', 'synchy'),
					'paused' => __('Paused', 'synchy'),
					'resumeReady' => __('Resume ready', 'synchy'),
					'success' => __('In Sync', 'synchy'),
					'error' => __('Sync Error', 'synchy'),
					'noChanges' => __('In Sync', 'synchy'),
					'awaitingBaseline' => __('Out of Sync', 'synchy'),
					'baseline' => __('Baseline', 'synchy'),
					'delta' => __('Delta', 'synchy'),
					'lastRun' => __('Last run', 'synchy'),
					'lastSync' => __('Last successful Sync', 'synchy'),
					'destination' => __('Destination', 'synchy'),
					'localPluginVersion' => __('Local Sentinel version', 'synchy'),
					'localSiteVersion' => __('Local site version', 'synchy'),
					'liveSiteVersion' => __('Live site version', 'synchy'),
					'versionState' => __('Version state', 'synchy'),
					'overrideVersion' => __('Override version', 'synchy'),
					'overrideVersionPlaceholder' => __('e.g. 1.0.1', 'synchy'),
					'overrideVersionHelp' => __('Force the local site version if the live site is showing a stale or incorrect version.', 'synchy'),
					'overrideVersionInvalid' => __('Enter a version in major.minor.patch format, e.g. 1.0.1.', 'synchy'),
					'overrideVersionConfirm' => __('Manually set the local site version? This does not change anything on the destination site.', 'synchy'),
					'overrideVersionApplying' => __('Setting version...', 'synchy'),
					'files' => __('Files', 'synchy'),
					'dbRows' => __('DB rows', 'synchy'),
					'duration' => __('Duration', 'synchy'),
					'site' => __('Site', 'synchy'),
					'pluginVersion' => __('Sentinel version', 'synchy'),
					'authenticatedAs' => __('Authenticated as', 'synchy'),
					'selectedScopes' => __('Selected scopes', 'synchy'),
					'needsBaseline' => __('Needs baseline', 'synchy'),
					'pendingBaseline' => __('Still need baseline', 'synchy'),
					'pendingChanges' => __('Pending changes', 'synchy'),
					'readyForPreview' => __('Ready for preview', 'synchy'),
					'noChangesInScope' => __('No changes', 'synchy'),
					'changedFiles' => __('Changed files', 'synchy'),
					'dbTables' => __('Database tables', 'synchy'),
					'previewSelectionTitle' => __('Pending Changes', 'synchy'),
					'previewSelectionHelp' => __('Review the pending file sections and database tables, then uncheck anything you do not want to send.', 'synchy'),
					'sampleRowIds' => __('Sample row IDs', 'synchy'),
					'syncRunning' => __('Sync Job Running', 'synchy'),
					'syncJobRunningWarning' => __('A Sync job is actively running. Do not make changes to this site (content, plugins, or settings) until it finishes — edits made mid-Sync can be lost or cause conflicts.', 'synchy'),
					'selectedChanges' => __('Selected changes', 'synchy'),
					'tableUpdates' => __('Table updates', 'synchy'),
					'sampleFiles' => __('Sample files', 'synchy'),
					'never' => __('Never', 'synchy'),
					'na' => __('N/A', 'synchy'),
					'previewDefault' => __('Run Preview to review changed files and database rows before syncing.', 'synchy'),
					'unknownError' => __('Backup & Restore hit an unexpected Sync error.', 'synchy'),
					'confirmSync' => __('Sync the previewed changes to the destination site now?', 'synchy'),
					'confirmFullSync' => __('Run a full Sync for the selected scopes and send all tracked files and rows to the destination site now?', 'synchy'),
					'confirmResumeSync' => __('Resume the remaining full Sync batches now?', 'synchy'),
					'confirmBaseline' => __('Mark the selected scopes as already baselined after a successful manual full restore to the destination site?', 'synchy'),
					'selectAtLeastOneScope' => __('Select at least one file or database scope first.', 'synchy'),
					'batches' => __('Batches', 'synchy'),
					'batchesComplete' => __('batches complete', 'synchy'),
					'currentBatch' => __('Current batch', 'synchy'),
					'pausePending' => __('Pause requested', 'synchy'),
					'updateAvailable' => __('Destination update available:', 'synchy'),
					'destinationUpToDate' => __('Destination Sentinel is up to date.', 'synchy'),
					'updateCheckPending' => __('Run or wait for the connection check to compare Sentinel versions.', 'synchy'),
					'confirmUpdateRemoteSynchy' => __('Update Sentinel on the destination site from this local plugin copy now?', 'synchy'),
					'updatingDestination' => __('Updating destination Sentinel...', 'synchy'),
					'updatingDestinationDetail' => __('Building a plugin package locally and sending it to the destination site.', 'synchy'),
					'destinationUpdated' => __('Destination Sentinel updated.', 'synchy'),
				],
			]
		);

		return;
	}

	if ($page !== 'synchy-export') {
		return;
	}

	$script_path = plugin_dir_path(__FILE__) . 'assets/export.js';

	if (!file_exists($script_path)) {
		return;
	}

	wp_enqueue_script(
		'synchy-export',
		plugin_dir_url(__FILE__) . 'assets/export.js',
		[],
		(string) filemtime($script_path),
		true
	);

	wp_localize_script(
		'synchy-export',
		'synchyExportConfig',
		[
			'ajaxUrl' => admin_url('admin-ajax.php'),
			'nonce' => wp_create_nonce('synchy_export_ajax'),
			'currentJob' => synchy_build_job_response(synchy_get_running_export_job()),
			'defaultPackageName' => synchy_strip_package_timestamp(synchy_get_default_package_name()),
			'packageTimestamp' => wp_date('Ymd-His'),
			'defaultStages' => synchy_get_export_stage_items([]),
			'strings' => [
				'filesProcessed' => __('Files processed:', 'synchy'),
				'unknownError' => __('Backup & Restore hit an unexpected error while exporting.', 'synchy'),
				'preparingLabel' => __('Preparing', 'synchy'),
				'startingExport' => __('Starting export job...', 'synchy'),
				'errorPhaseLabel' => __('Error', 'synchy'),
				'completeTitle' => __('Backup & Restore export complete', 'synchy'),
				'errorTitle' => __('Backup & Restore export needs attention', 'synchy'),
			],
		]
	);
});
