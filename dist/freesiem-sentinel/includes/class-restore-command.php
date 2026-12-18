<?php

if (!defined('ABSPATH')) {
	exit;
}

/**
 * Restores a Backup & Restore package over this site, using the same steps as installer.php.
 */
class Freesiem_Restore_Command
{
	/**
	 * Replaces this site's database and files with a Backup & Restore package.
	 *
	 * wp-config.php is kept, apart from the table prefix when the package uses another one.
	 *
	 * ## OPTIONS
	 *
	 * <package>
	 * : Path to the package zip.
	 *
	 * [--new-url=<url>]
	 * : Address the restored site will use. Defaults to this site's current address.
	 *
	 * [--yes]
	 * : Skip the confirmation.
	 *
	 * ## EXAMPLES
	 *
	 *     wp freesiem restore ~/package.zip --new-url=https://new-site.example.com
	 *
	 * @when after_wp_load
	 */
	public function __invoke(array $args, array $assoc_args): void
	{
		global $wpdb;

		define('SYNCHY_INSTALLER_LIBRARY', true);
		require_once FREESIEM_SENTINEL_PLUGIN_DIR . 'includes/synchy/assets/installer-template.php';

		$package = realpath((string) $args[0]);
		$new_url = synchyInstallerNormalizeUrl((string) ($assoc_args['new-url'] ?? home_url()));
		$root = untrailingslashit(wp_normalize_path(ABSPATH));

		if ($package === false || !is_readable($package)) {
			WP_CLI::error('Cannot read the package: ' . $args[0]);
		}

		if (is_multisite()) {
			WP_CLI::error('Multisite is not supported.');
		}

		if (!preg_match('#^https?://[^/\s]+#i', $new_url)) {
			WP_CLI::error('--new-url must start with http:// or https://.');
		}

		if (!is_writable($root)) {
			WP_CLI::error('The WordPress folder is not writable: ' . $root);
		}

		$has_database = synchyInstallerArchiveContainsDatabase($package);

		try {
			$unpacked_size = $this->check_package($package);
			$workspace = $this->prepare_workspace($root, $unpacked_size);
		} catch (Throwable $throwable) {
			WP_CLI::error($throwable->getMessage());
		}

		WP_CLI::log('Package:  ' . $package);
		WP_CLI::log('Site:     ' . $root);
		WP_CLI::log('Database: ' . ($has_database ? DB_NAME . ' on ' . DB_HOST . ' (will be erased)' : 'not in this package, left alone'));
		WP_CLI::log('Address:  ' . $new_url);
		WP_CLI::confirm('Replace this site with the package?', $assoc_args);

		$this->show_progress();

		$messages = [];
		$warnings = [];
		$error = '';
		$started = false;
		$extracted = synchyInstallerPath($workspace, 'extracted');

		try {
			SynchyInstallerProgress::start($workspace, 'cli', $has_database);
			$started = true;
			synchyInstallerWriteMaintenanceFile($root);
			synchyInstallerExtractArchive($package, $extracted, $messages);

			if ($has_database) {
				$this->restore_database(synchyInstallerPath($extracted, 'synchy/database.sql'), $new_url, $messages, $warnings);
			}

			synchyInstallerCopyFiles($extracted, $root, $messages, $warnings);
			synchyInstallerEnsureHtaccess($root, $new_url, $messages);
		} catch (Throwable $throwable) {
			$error = $throwable->getMessage();
		}

		if ($started) {
			synchyInstallerRemoveMaintenanceFile($root);
			SynchyInstallerProgress::finish($error === '' ? 'complete' : 'failed', $error, $messages);
			synchyInstallerRemoveTree($workspace);

			// The code and data loaded at startup belong to the replaced site; do not let them write back.
			remove_all_actions('shutdown');
			wp_cache_flush();
		}

		foreach (array_unique($warnings) as $warning) {
			WP_CLI::warning($warning);
		}

		if ($error !== '') {
			WP_CLI::error($error);
		}

		WP_CLI::success('Restored to ' . $new_url . '. Re-enter API keys, check the site, then delete the package zip.');
	}

	/**
	 * Checks the zip, and its checksum when the manifest is beside it. Returns the unpacked size.
	 */
	private function check_package(string $package): int
	{
		$zip = new ZipArchive();

		if ($zip->open($package) !== true) {
			throw new RuntimeException('This is not a readable zip file.');
		}

		$size = 0;
		$is_site = false;

		for ($index = 0; $index < $zip->numFiles; $index++) {
			$entry = $zip->statIndex($index);
			$size += (int) ($entry['size'] ?? 0);
			$is_site = $is_site || str_starts_with((string) ($entry['name'] ?? ''), 'wp-content/');
		}

		$zip->close();

		if (!$is_site) {
			throw new RuntimeException('This is not a site package. If it is the "-ddev-download.zip" bundle, unzip it and use the package zip inside.');
		}

		$manifest = json_decode((string) @file_get_contents(substr($package, 0, -4) . '-manifest.json'), true);
		$checksum = (string) ($manifest['artifacts']['archive']['sha256'] ?? '');

		if ($checksum !== '' && !hash_equals($checksum, (string) hash_file('sha256', $package))) {
			throw new RuntimeException('The package does not match its manifest. Copy it again.');
		}

		return $size;
	}

	/**
	 * A private folder outside the website: the unpacked database must never be reachable by URL.
	 */
	private function prepare_workspace(string $root, int $unpacked_size): string
	{
		$temp = untrailingslashit(wp_normalize_path((string) realpath(sys_get_temp_dir())));
		$workspace = $temp . '/freesiem-restore-' . md5($root);

		if (str_starts_with($temp . '/', $root . '/')) {
			throw new RuntimeException('The temporary folder is inside the website. Set TMPDIR to a folder outside it.');
		}

		if (!is_dir($workspace) && !@mkdir($workspace, 0700)) {
			throw new RuntimeException('Could not create ' . $workspace . '.');
		}

		// The name is predictable, so refuse a folder another user on this server put there.
		if (is_link($workspace) || (function_exists('posix_geteuid') && fileowner($workspace) !== posix_geteuid())) {
			throw new RuntimeException($workspace . ' belongs to someone else. Set TMPDIR to a private folder.');
		}

		chmod($workspace, 0700);
		$free = @disk_free_space($workspace);

		if ($free !== false && $free < $unpacked_size * 1.1) {
			throw new RuntimeException('Not enough space in ' . $temp . ': ' . size_format($unpacked_size) . ' needed. Set TMPDIR to a larger disk.');
		}

		return $workspace;
	}

	private function restore_database(string $sql_path, string $new_url, array &$messages, array &$warnings): void
	{
		global $wpdb;

		// Everything that can be refused is checked before the old database is dropped.
		$prefix = $this->read_package_prefix($sql_path);
		$config = $prefix === $wpdb->prefix ? null : $this->prepare_config_prefix($prefix);

		// Unpacking can outlast the idle limit of the connection WordPress opened.
		if (!$wpdb->check_connection(false) || !$wpdb->dbh instanceof mysqli) {
			throw new RuntimeException('Lost the database connection. Nothing in the database was changed.');
		}

		$connection = $wpdb->dbh;
		$connection->set_charset('utf8mb4');

		synchyInstallerDropDatabaseObjects($connection, $messages);
		synchyInstallerImportDatabase($sql_path, $connection, $messages);

		if ($config !== null && file_put_contents($config['path'], $config['contents'], LOCK_EX) === false) {
			throw new RuntimeException('Could not save the table prefix. Set $table_prefix to "' . $prefix . '" in wp-config.php.');
		}

		$old_urls = [];
		$result = $connection->query('SELECT option_value FROM ' . synchyInstallerQuoteIdentifier($prefix . 'options') . " WHERE option_name IN ('home', 'siteurl')");

		while ($result instanceof mysqli_result && ($row = $result->fetch_row())) {
			$old_urls[] = synchyInstallerNormalizeUrl((string) $row[0]);
		}

		$old_urls = array_values(array_diff(array_unique(array_filter($old_urls)), [$new_url]));

		foreach ($old_urls as $pass => $old_url) {
			synchyInstallerSearchReplace($old_url, $new_url, $connection, $messages, $warnings, $pass, count($old_urls));
		}

		synchyInstallerForceCoreUrls($connection, $prefix, $new_url, $messages);
	}

	private function read_package_prefix(string $sql_path): string
	{
		$handle = @fopen($sql_path, 'rb');
		$tables = [];

		while ($handle !== false && ($line = fgets($handle)) !== false) {
			if (preg_match('/^-- Table: (\w+)\s*$/', $line, $match)) {
				$tables[$match[1]] = true;
			}
		}

		if ($handle !== false) {
			fclose($handle);
		}

		foreach (array_keys($tables) as $table) {
			$prefix = substr((string) $table, 0, -7);

			if (str_ends_with((string) $table, 'options') && isset($tables[$prefix . 'posts'], $tables[$prefix . 'users'])) {
				return $prefix;
			}
		}

		throw new RuntimeException('The package database has no WordPress tables. Nothing in the database was changed.');
	}

	private function prepare_config_prefix(string $prefix): array
	{
		$path = file_exists(ABSPATH . 'wp-config.php') ? ABSPATH . 'wp-config.php' : dirname(ABSPATH) . '/wp-config.php';
		$contents = preg_replace('/^(\s*\$table_prefix\s*=\s*)[^;]+;/m', '${1}\'' . $prefix . '\';', (string) @file_get_contents($path), -1, $count);

		if ($count !== 1 || !is_string($contents) || !is_writable($path)) {
			throw new RuntimeException('The package uses the table prefix "' . $prefix . '", which could not be set in wp-config.php. Nothing in the database was changed.');
		}

		return ['path' => $path, 'contents' => $contents];
	}

	private function show_progress(): void
	{
		$last_stage = '';
		$last_percent = -5;

		// One line per step or 5%, so it reads the same in a terminal, a log or another tool.
		SynchyInstallerProgress::$listener = static function (array $status) use (&$last_stage, &$last_percent): void {
			if ($status['state'] === 'failed' || ($status['stage'] === $last_stage && $status['percent'] < $last_percent + 5)) {
				return;
			}

			$last_stage = $status['stage'];
			$last_percent = $status['percent'];
			WP_CLI::log(sprintf('%3d%%  %s%s', $status['percent'], $status['stage'], $status['detail'] !== '' ? ' (' . $status['detail'] . ')' : ''));
		};
	}
}
