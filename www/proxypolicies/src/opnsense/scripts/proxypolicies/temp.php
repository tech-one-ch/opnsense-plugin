#!/usr/local/bin/php
<?php

/*
 * Proxy Policies: temporary access grants (/var/proxypolicies/grants.json, read by the Squid helper temp_check.py).
 *   temp.php list    ("proxypolicies temp list")   JSON {"rows": [...]} of the grants not expired yet
 *   temp.php purge   ("proxypolicies temp purge")  remove the expired grants (hourly cron); JSON {"status", "removed"}
 * The GUI (TempController) adds and deletes grants itself; both use the same lock and the same atomic write
 * (temp file + rename, file 644, directory 755: the helper runs as the squid user).
 */

const GRANTS = '/var/proxypolicies/grants.json';
const LOCK = '/var/run/proxypolicies_temp.lock';

function read_grants()
{
    if (!is_readable(GRANTS)) {
        return [];
    }
    $data = json_decode((string)file_get_contents(GRANTS), true);
    return is_array($data) ? array_values(array_filter($data, 'is_array')) : [];
}

function write_grants(array $grants)
{
    $dir = dirname(GRANTS);
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
    @chmod($dir, 0755);
    $tmp = GRANTS . '.tmp' . getmypid();
    if (@file_put_contents($tmp, json_encode(array_values($grants), JSON_PRETTY_PRINT)) === false) {
        return false;
    }
    @chmod($tmp, 0644);
    return @rename($tmp, GRANTS);
}

$args = array_slice($argv, 1);
$cmd = $args[0] ?? 'list';
$now = time();

if ($cmd === 'purge') {
    $lock = fopen(LOCK, 'c');
    if ($lock !== false) {
        flock($lock, LOCK_EX);
    }
    $grants = read_grants();
    $keep = array_filter($grants, function ($g) use ($now) {
        return (int)($g['expires'] ?? 0) > $now;
    });
    $removed = count($grants) - count($keep);
    $ok = $removed == 0 || write_grants($keep);
    if ($lock !== false) {
        flock($lock, LOCK_UN);
        fclose($lock);
    }
    echo json_encode(['status' => $ok ? 'ok' : 'failed', 'removed' => $removed]) . "\n";
    exit(0);
}

$rows = [];
foreach (read_grants() as $g) {
    if ((int)($g['expires'] ?? 0) > $now) {
        $rows[] = $g;
    }
}
echo json_encode(['rows' => $rows], JSON_INVALID_UTF8_SUBSTITUTE) . "\n";
