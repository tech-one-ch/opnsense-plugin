#!/usr/local/bin/php
<?php

/*
 * Proxy Policies: download the domain lists that have a URL ("proxypolicies fetch [force]").
 * - only lists whose refresh interval is over (or all with "force");
 * - curl, http(s) only, HTTP errors refused, 120 s, 50 MB max; a download without any valid name keeps the previous file;
 *   formats: one name per line, hosts file ("0.0.0.0 name"), AdBlock ("||name^");
 *   "#" and "!" comments; invalid names dropped; "wildcard" lists: each name also covers its subdomains (".name");
 * - result: /usr/local/etc/squid/proxypolicies-remote/<uuid>.domains (+ <uuid>.json status), max 2,000,000 entries;
 * - if a file changed: "squid -k parse" (old files restored on error) then "squid -k reconfigure".
 * Prints a JSON summary. Run hourly by cron (proxypolicies_cron) and by the "Download now" button.
 */

require_once('/usr/local/opnsense/mvc/script/load_phalcon.php');

use OPNsense\ProxyPolicies\Generator;

ini_set('memory_limit', '1024M');
const MAX_ENTRIES = 2000000;
const MAX_BYTES = 52428800;

$force = in_array('force', array_slice($argv, 1));
// one download at a time (hourly cron, "Download now", background download after Apply)
$lock = fopen('/var/run/proxypolicies_fetch.lock', 'c');
if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
    echo json_encode(['status' => 'ok', 'lists' => [], 'reloaded' => false, 'message' => 'a download is already running']) . "\n";
    exit(0);
}
$dir = Generator::REMOTE_DIR;
@mkdir($dir, 0755, true);
$ctx = Generator::context();
if (!$ctx['enabled']) {
    echo json_encode(['status' => 'ok', 'lists' => [], 'reloaded' => false, 'message' => 'plugin disabled']) . "\n";
    exit(0);
}
$summary = ['status' => 'ok', 'lists' => [], 'reloaded' => false];
$changed = [];

foreach ($ctx['lists'] as $uuid => $list) {
    if ($list['url'] === '' || !$list['enabled']) {
        continue;
    }
    $data_file = "{$dir}/{$uuid}.domains";
    $status_file = "{$dir}/{$uuid}.json";
    $status = is_file($status_file) ? (json_decode(file_get_contents($status_file), true) ?: []) : [];
    $due = $force || empty($status['time']) || ($status['url'] ?? '') !== $list['url']
        || ($status['wildcard'] ?? null) !== $list['wildcard'] || time() - (int)$status['time'] >= $list['refresh'] * 3600;
    if (!$due) {
        continue;
    }
    $tmp = tempnam('/tmp', 'sacl');
    // --fail: an HTTP error (404, 500...) is a download error, never an (empty) list
    $cmd = '/usr/local/bin/curl -sSfL --proto =http,https --proto-redir =http,https --max-time 120 --max-filesize ' . MAX_BYTES
        . ' -A ' . escapeshellarg('OPNsense-ProxyPolicies') . ' -o ' . escapeshellarg($tmp) . ' ' . escapeshellarg($list['url']) . ' 2>&1';
    $out = [];
    $rc = 0;
    exec($cmd, $out, $rc);
    $entry = ['name' => $list['name'], 'time' => time(), 'url' => $list['url'], 'wildcard' => $list['wildcard']];
    if ($rc != 0 || !is_file($tmp)) {
        // keep the previous file: a temporary download error must not empty the list
        $entry += ['error' => trim(implode(' ', $out)) ?: "curl exit code {$rc}",
            'count' => $status['count'] ?? 0, 'updated' => $status['updated'] ?? null];
        @unlink($tmp);
        file_put_contents($status_file, json_encode($entry));
        chmod($status_file, 0644);
        $summary['lists'][] = $entry;
        continue;
    }
    $names = [];
    $fh = fopen($tmp, 'r');
    while (($line = fgets($fh)) !== false) {
        $line = trim(preg_replace('/[#!].*$/', '', $line));
        if ($line === '') {
            continue;
        }
        if (preg_match('/^\|\|([^\^\/$]+)\^?/', $line, $m)) {
            $name = $m[1];                       // AdBlock ||name^
        } else {
            $f = preg_split('/\s+/', $line);
            $name = (count($f) > 1 && filter_var($f[0], FILTER_VALIDATE_IP)) ? $f[1] : $f[0];   // hosts file or plain
        }
        $name = strtolower(rtrim(preg_replace('/^\*\./', '.', $name), '.'));
        if ($name === '' || $name === 'localhost' || filter_var(ltrim($name, '.'), FILTER_VALIDATE_IP)
            || strlen($name) > 253 || !preg_match(Generator::DOMAIN_RE, $name) || strpos(ltrim($name, '.'), '.') === false) {
            continue;
        }
        if ($list['wildcard'] && $name[0] !== '.') {
            $name = '.' . $name;
        }
        $names[$name] = true;
        if (count($names) > MAX_ENTRIES) {
            break;
        }
    }
    fclose($fh);
    @unlink($tmp);
    if (empty($names)) {
        // HTML page, login page, wrong format...: keep the previous list (an emptied block list would let everything through)
        $entry += ['error' => 'no valid name in the downloaded file (not a domain list?): previous list kept',
            'count' => $status['count'] ?? 0, 'updated' => $status['updated'] ?? null];
        file_put_contents($status_file, json_encode($entry));
        chmod($status_file, 0644);
        $summary['lists'][] = $entry;
        continue;
    }
    $clean = Generator::dedup(array_keys($names));
    $content = implode("\n", $clean) . (empty($clean) ? '' : "\n");
    $old = is_file($data_file) ? file_get_contents($data_file) : null;
    $entry += ['error' => count($names) > MAX_ENTRIES ? 'truncated to ' . MAX_ENTRIES . ' entries' : '',
        'count' => count($clean), 'updated' => $old === $content ? ($status['updated'] ?? time()) : time()];
    if ($old !== $content) {
        // written to a temporary file now, swapped in below under the Apply lock
        $changed[$data_file] = $old;
        file_put_contents("{$data_file}.new", $content);
        chmod("{$data_file}.new", 0644);
    }
    file_put_contents($status_file, json_encode($entry));
    chmod($status_file, 0644);
    $summary['lists'][] = $entry;
}

if (!empty($changed)) {
    // same lock as Apply: never swap files while an Apply writes and checks the configuration
    $apply_lock = Generator::lock();
    foreach (array_keys($changed) as $file) {
        rename("{$file}.new", $file);
    }
    list($ok, $errors) = Generator::parseCheck();
    if (!$ok) {
        foreach ($changed as $file => $old) {
            file_put_contents($file, $old ?? '');
        }
        $summary['status'] = 'failed';
        $summary['errors'] = $errors;
    } elseif (is_file('/var/run/squid/squid.pid')) {
        exec('/usr/local/sbin/squid -k reconfigure -f ' . escapeshellarg(Generator::SQUID_CONF) . ' 2>&1');
        $summary['reloaded'] = true;
    }
    Generator::unlock($apply_lock);
}
echo json_encode($summary) . "\n";
