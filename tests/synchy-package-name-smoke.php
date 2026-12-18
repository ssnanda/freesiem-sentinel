<?php

if (!defined('ABSPATH')) {
	exit('Run this with wp eval-file tests/synchy-package-name-smoke.php');
}

$assert = static function (bool $condition, string $message): void {
	if (!$condition) {
		throw new RuntimeException($message);
	}
};
$today = wp_date('Ymd');
$default = synchy_strip_package_timestamp(synchy_get_default_package_name());

foreach (['' => $default, $default . '-20260815-034600' => $default, 'My Backup' => 'my-backup', 'nightly-20260815-034600.zip' => 'nightly'] as $saved => $base) {
	$name = synchy_get_stamped_package_name((string) $saved);
	$assert((bool) preg_match('/^' . preg_quote($base, '/') . '-' . $today . '-\d{6}$/', $name), 'Unexpected package name ' . $name . ' for "' . $saved . '".');
}

$options = synchy_sanitize_export_options(['package_name' => $default . '-20260815-034600']);
$assert($options['package_name'] === '', 'A generated name should not be saved.');
$options = synchy_sanitize_export_options(['package_name' => 'nightly']);
$assert($options['package_name'] === 'nightly', 'A custom name should be saved.');

echo "synchy-package-name-smoke: ok\n";
