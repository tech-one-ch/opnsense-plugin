#!/usr/local/bin/php
<?php

/*
 * Proxy Policies: activity report ("proxypolicies report <24h|7d|30d> <interface|all>"), printed as JSON:
 *   {totals:{allow,deny,learn,bytes}, top_sites:[{host,count,bytes}], top_denied:[{host,count}],
 *    top_users:[{user,count,bytes}], top_clients:[{client,count,bytes}], per_network:[{network,allow,deny}],
 *    hourly:[{t,allow,deny}]}   (top lists: 20 entries; t = epoch of the hour; learn counts as allowed in
 *    top_sites / per_network / hourly)
 * Sources: /var/log/squid/proxypolicies.log (computed live) and the rotated proxypolicies.log.N.gz (newsyslog, daily, 14 kept).
 * The aggregates of a rotated file entirely inside the period are cached in /var/proxypolicies/stats/<hash>.json
 * (hash of the file mtime + size + the network map: renaming .0.gz -> .1.gz keeps the cache).
 * Counting: one request per decision line; the transparent HTTPS tunnel lines (ref "tls") only add their bytes;
 * authentication challenges (407 without a decision) are not decisions and are skipped.
 */

require_once('/usr/local/opnsense/mvc/script/load_phalcon.php');

use OPNsense\ProxyPolicies\Generator;
use OPNsense\ProxyPolicies\LogReader;

ini_set('memory_limit', '512M');

const STATS_DIR = '/var/proxypolicies/stats';
const TOP = 20;
const CACHE_KEEP = 2000;     // entries kept per map in a cached file (bounded size)
const CACHE_VERSION = 1;

$args = array_slice($argv, 1);
if (count($args) == 1 && strpos($args[0], ' ') !== false) {
    $args = preg_split('/\s+/', trim($args[0]));
}
$periods = ['24h' => 86400, '7d' => 7 * 86400, '30d' => 30 * 86400];
$period = isset($periods[$args[0] ?? '']) ? $args[0] : '24h';
$filter = $args[1] ?? 'all';
if (!preg_match('/^[a-z0-9_]{1,32}$/', $filter)) {
    $filter = 'all';
}
$now = time();
$start = $now - $periods[$period];

// network map: interface -> [label, cidr] (enabled or not: old lines of a disabled network still count)
$ctx = Generator::context();
$nets = [];
foreach ($ctx['networks'] as $n) {
    $nets[$n['if']] = ['label' => $n['label'], 'cidr' => $n['cidr']];
}
ksort($nets);
$net_hash = sha1(json_encode(array_map(function ($n) {
    return $n['cidr'];
}, $nets)));

$net_cache = [];
/**
 * Network (interface) of a log line: the network containing the client, else the network of a default decision.
 */
function network_of($client, $ref, array $nets, array &$cache)
{
    if (!isset($cache[$client])) {
        $cache[$client] = 'other';
        if (filter_var($client, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            foreach ($nets as $if => $n) {
                if ($n['cidr'] !== null && Generator::ipInCidr($client, $n['cidr'])) {
                    $cache[$client] = $if;
                    break;
                }
            }
        }
    }
    if ($cache[$client] === 'other' && strpos($ref, 'n_') === 0 && isset($nets[substr($ref, 2)])) {
        return substr($ref, 2);
    }
    return $cache[$client];
}

function empty_agg()
{
    return ['allow' => 0, 'deny' => 0, 'learn' => 0, 'bytes' => 0,
        'sites' => [], 'denied' => [], 'users' => [], 'clients' => [], 'hourly' => []];
}

/**
 * Aggregate one log file (plain or gzip) per network, lines with a time >= $since only.
 * @return array ['min' => first time, 'max' => last time, 'nets' => [if => agg]]
 */
function aggregate_file($file, $since, array $nets, array &$net_cache)
{
    $out = ['min' => null, 'max' => null, 'nets' => []];
    $fh = substr($file, -3) === '.gz' ? @gzopen($file, 'r') : @fopen($file, 'r');
    if ($fh === false) {
        return $out;
    }
    $gz = substr($file, -3) === '.gz';
    while (($line = ($gz ? gzgets($fh, 65536) : fgets($fh, 65536))) !== false) {
        $row = LogReader::parseLine($line);
        if ($row === null) {
            continue;
        }
        $ts = (int)$row[0];
        $out['min'] = $out['min'] === null ? $ts : min($out['min'], $ts);
        $out['max'] = $out['max'] === null ? $ts : max($out['max'], $ts);
        if ($ts < $since) {
            continue;
        }
        $e = LogReader::entry($row, []);
        $if = network_of($e['client'], $e['ref'], $nets, $net_cache);
        if (!isset($out['nets'][$if])) {
            $out['nets'][$if] = empty_agg();
        }
        $a = &$out['nets'][$if];
        $bytes = max(0, $e['bytes']);
        $a['bytes'] += $bytes;
        $host = $e['host'];
        $user = $e['user'];
        $client = $e['client'];
        if ($e['ref'] === 'tls') {
            // transparent HTTPS tunnel: the decision was the previous line, only add the bytes
            if ($host !== '') {
                $a['sites'][$host][1] = ($a['sites'][$host][1] ?? 0) + $bytes;
                $a['sites'][$host][0] = $a['sites'][$host][0] ?? 0;
            }
            $a['clients'][$client][1] = ($a['clients'][$client][1] ?? 0) + $bytes;
            $a['clients'][$client][0] = $a['clients'][$client][0] ?? 0;
            if ($user !== '') {
                $a['users'][$user][1] = ($a['users'][$user][1] ?? 0) + $bytes;
                $a['users'][$user][0] = $a['users'][$user][0] ?? 0;
            }
            unset($a);
            continue;
        }
        $v = $e['verdict'];
        if ($v === '-' || substr($e['status'], -4) === '/407') {
            // no decision (authentication challenge, or a line of another kind)
            unset($a);
            continue;
        }
        $a[$v]++;
        $hour = $ts - $ts % 3600;
        $allowed = $v !== 'deny';
        $a['hourly'][$hour][$allowed ? 0 : 1] = ($a['hourly'][$hour][$allowed ? 0 : 1] ?? 0) + 1;
        $a['hourly'][$hour] += [0, 0];
        if ($host !== '') {
            if ($allowed) {
                $a['sites'][$host][0] = ($a['sites'][$host][0] ?? 0) + 1;
                $a['sites'][$host][1] = ($a['sites'][$host][1] ?? 0) + $bytes;
            } else {
                $a['denied'][$host] = ($a['denied'][$host] ?? 0) + 1;
            }
        }
        $a['clients'][$client][0] = ($a['clients'][$client][0] ?? 0) + 1;
        $a['clients'][$client][1] = ($a['clients'][$client][1] ?? 0) + $bytes;
        if ($user !== '') {
            $a['users'][$user][0] = ($a['users'][$user][0] ?? 0) + 1;
            $a['users'][$user][1] = ($a['users'][$user][1] ?? 0) + $bytes;
        }
        unset($a);
    }
    $gz ? gzclose($fh) : fclose($fh);
    return $out;
}

/**
 * Keep the $n biggest entries of a map (count or [count, bytes]).
 */
function top_map(array $map, $n)
{
    uasort($map, function ($x, $y) {
        $cx = is_array($x) ? $x[0] * 1e12 + $x[1] : $x;
        $cy = is_array($y) ? $y[0] * 1e12 + $y[1] : $y;
        return $cy <=> $cx;
    });
    return array_slice($map, 0, $n, true);
}

function merge_agg(array &$into, array $a)
{
    foreach (['allow', 'deny', 'learn', 'bytes'] as $k) {
        $into[$k] += $a[$k] ?? 0;
    }
    foreach (['sites', 'users', 'clients'] as $k) {
        foreach ($a[$k] ?? [] as $key => $v) {
            $into[$k][$key][0] = ($into[$k][$key][0] ?? 0) + $v[0];
            $into[$k][$key][1] = ($into[$k][$key][1] ?? 0) + $v[1];
        }
    }
    foreach ($a['denied'] ?? [] as $key => $v) {
        $into['denied'][$key] = ($into['denied'][$key] ?? 0) + $v;
    }
    foreach ($a['hourly'] ?? [] as $t => $v) {
        $into['hourly'][$t][0] = ($into['hourly'][$t][0] ?? 0) + $v[0];
        $into['hourly'][$t][1] = ($into['hourly'][$t][1] ?? 0) + $v[1];
    }
}

// files of the period, newest first: the current log, then proxypolicies.log.0.gz, .1.gz...
$files = [];
if (is_readable(LogReader::LOG)) {
    $files[] = [LogReader::LOG, false];
}
$rotated = glob(LogReader::LOG . '.*') ?: [];
usort($rotated, function ($a, $b) {
    return filemtime($b) <=> filemtime($a);
});
foreach ($rotated as $f) {
    if (preg_match('/\.log\.[0-9]+(\.gz|\.bz2)?$/', $f) && substr($f, -4) !== '.bz2') {
        $files[] = [$f, true];
    }
}

@mkdir(STATS_DIR, 0700, true);
$used_cache = [];
$per_net = [];      // if => agg (all files)
foreach ($files as list($file, $rotated_file)) {
    clearstatcache(true, $file);
    $mtime = @filemtime($file);
    if ($mtime === false || $mtime < $start) {
        // last line older than the period
        continue;
    }
    $data = null;
    if ($rotated_file) {
        $key = sha1(CACHE_VERSION . '|' . $mtime . '|' . filesize($file) . '|' . $net_hash);
        $cache_file = STATS_DIR . "/{$key}.json";
        $used_cache[] = basename($cache_file);
        if (is_readable($cache_file)) {
            $cached = json_decode(file_get_contents($cache_file), true);
            if (is_array($cached) && isset($cached['nets']) && $cached['min'] !== null && $cached['min'] >= $start) {
                $data = $cached;
            }
        }
        if ($data === null) {
            $full = aggregate_file($file, 0, $nets, $net_cache);
            if ($full['min'] !== null && $full['min'] >= $start) {
                // entirely inside the period: usable as is, and cacheable (bounded maps)
                foreach ($full['nets'] as $if => $a) {
                    foreach (['sites', 'denied', 'users', 'clients'] as $k) {
                        $full['nets'][$if][$k] = top_map($a[$k], CACHE_KEEP);
                    }
                }
                $tmp = $cache_file . '.tmp';
                if (@file_put_contents($tmp, json_encode($full)) !== false) {
                    @rename($tmp, $cache_file);
                }
                $data = $full;
            } else {
                // the file starts before the period: count only the lines of the period (not cached)
                $data = aggregate_file($file, $start, $nets, $net_cache);
            }
        }
    } else {
        $data = aggregate_file($file, $start, $nets, $net_cache);
    }
    foreach ($data['nets'] as $if => $a) {
        if (!isset($per_net[$if])) {
            $per_net[$if] = empty_agg();
        }
        merge_agg($per_net[$if], $a);
    }
}
// drop cache files of rotated logs that no longer exist (or of another network map) after 40 days
foreach (glob(STATS_DIR . '/*.json') ?: [] as $f) {
    if (!in_array(basename($f), $used_cache) && filemtime($f) < $now - 40 * 86400) {
        @unlink($f);
    }
}

$total = empty_agg();
$per_network = [];
foreach ($per_net as $if => $a) {
    if ($filter !== 'all' && $if !== $filter) {
        continue;
    }
    merge_agg($total, $a);
    $per_network[] = ['network' => $nets[$if]['label'] ?? ($if === 'other' ? 'other' : $if),
        'allow' => $a['allow'] + $a['learn'], 'deny' => $a['deny']];
}
usort($per_network, function ($x, $y) {
    return ($y['allow'] + $y['deny']) <=> ($x['allow'] + $x['deny']);
});

$list = function (array $map, $key) {
    $out = [];
    foreach (top_map($map, TOP) as $k => $v) {
        $out[] = [$key => (string)$k, 'count' => $v[0], 'bytes' => $v[1]];
    }
    return $out;
};
$top_denied = [];
foreach (top_map($total['denied'], TOP) as $host => $count) {
    $top_denied[] = ['host' => (string)$host, 'count' => $count];
}
$hourly = [];
for ($t = $start - $start % 3600; $t <= $now; $t += 3600) {
    $hourly[] = ['t' => $t, 'allow' => $total['hourly'][$t][0] ?? 0, 'deny' => $total['hourly'][$t][1] ?? 0];
}

echo json_encode([
    'totals' => ['allow' => $total['allow'], 'deny' => $total['deny'], 'learn' => $total['learn'], 'bytes' => $total['bytes']],
    'top_sites' => $list($total['sites'], 'host'),
    'top_denied' => $top_denied,
    'top_users' => $list($total['users'], 'user'),
    'top_clients' => $list($total['clients'], 'client'),
    'per_network' => $per_network,
    'hourly' => $hourly,
], JSON_INVALID_UTF8_SUBSTITUTE) . "\n";
