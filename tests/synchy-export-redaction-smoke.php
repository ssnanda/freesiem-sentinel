<?php

if (!defined('ABSPATH')) {
	exit('Run this with wp eval-file tests/synchy-export-redaction-smoke.php');
}

global $wpdb;

$assert = static function (bool $condition, string $message): void {
	if (!$condition) {
		throw new RuntimeException($message);
	}
};

foreach (['api_key', 'stripe_live_secret_key', 'ajcore_ajphone_client_secret_2', 'apiKey', 'zoho_mail_refresh_token', 'destination_application_password', 'litespeed.conf.api_key', 'smtp_pass'] as $name) {
	$assert(synchy_is_secret_name($name), $name . ' should be treated as a credential.');
}

foreach (['finding_key', 'account_key', 'wp_password_reset_subject', 'zoho_mail_token_expires_at', 'moderation_keys', 'reservation_resource_key', 'smtp_auth', 'ajcore_mail_pipelines_pass'] as $name) {
	$assert(!synchy_is_secret_name($name), $name . ' should be kept.');
}

$settings = ['smtp_host' => 'mail.example.com', 'api_key' => 'abc12345', 'nested' => ['clientSecret' => 'def67890', 'disable_password' => '1']];
$expected = ['smtp_host' => 'mail.example.com', 'api_key' => '', 'nested' => ['clientSecret' => '', 'disable_password' => '1']];
$assert(unserialize(synchy_redact_secrets(serialize($settings))) === $expected, 'Serialized settings should keep everything but credentials.');
$assert(json_decode(synchy_redact_secrets((string) json_encode($settings)), true) === $expected, 'JSON settings should keep everything but credentials.');
$assert(synchy_redact_secrets('{"a":{},"b":1.0}') === '{"a":{},"b":1.0}', 'Clean JSON should be unchanged.');
$assert(!str_contains(synchy_redact_secrets('O:3:"Foo":1:{s:5:"token";s:8:"abc12345";}'), 'abc12345'), 'Objects holding a credential should be dropped.');

$row = synchy_redact_export_row($wpdb->options, ['option_id' => '1', 'option_name' => 'my_api_key', 'option_value' => 'abc12345', 'autoload' => 'yes'], ['option_id', 'option_name']);
$assert($row === ['option_id' => '1', 'option_name' => 'my_api_key', 'option_value' => '', 'autoload' => 'yes'], 'Only the option value should be blanked.');
$user = ['ID' => '1', 'user_pass' => '$P$hash'];
$assert(synchy_redact_export_row($wpdb->users, $user, ['ID']) === $user, 'User logins should be kept.');

echo "synchy-export-redaction-smoke: ok\n";
