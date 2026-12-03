#!/usr/local/bin/php
<?php

/*
 * Proxy Policies: open connections ("proxypolicies active"), from the Squid cache manager report "active_requests" on the
 * plugin's local manager listener (http_port 127.0.0.1:3127 name=proxypolicies_mgr, manager requests from localhost only).
 * Prints {"status": "ok"|"failed", "message": ..., "rows": [{client, user, uri, start, bytes}]} (raw values: the
 * controller sanitises them, they come from clients). Report format (one block per request):
 *   Connection: 0x...
 *       FD 12, read 345, wrote 6789
 *       ...
 *       remote: 192.168.10.11:51234
 *       local: 192.168.10.1:3128
 *   uri www.example.com:443
 *   logType TCP_TUNNEL
 *   out.offset 0, out.size 0
 *   start 1795648889.199000 (12.345 seconds ago)
 *   username jdoe
 */

const MGR_URL = 'http://127.0.0.1:3127/squid-internal-mgr/active_requests';
const MAX_ROWS = 5000;

function fail($msg)
{
    echo json_encode(['status' => 'failed', 'message' => $msg, 'rows' => []]) . "\n";
    exit(0);
}

// curl (PHP's HTTP/1.0 stream gets an empty body from the Squid cache manager); --noproxy: never via a proxy
$out = [];
$rc = 0;
exec('/usr/local/bin/curl -s --noproxy "*" -m 5 -w "\\n%{http_code}" ' . escapeshellarg(MGR_URL) . ' 2>/dev/null', $out, $rc);
$code = (int)array_pop($out);
if ($rc != 0 || $code == 0) {
    fail('cache manager not reachable on 127.0.0.1:3127 (Apply the Proxy Policies configuration first)');
}
if ($code != 200) {
    fail("cache manager answered HTTP {$code}");
}
$text = implode("\n", $out);

$rows = [];
$cur = null;
$flush = function () use (&$cur, &$rows) {
    if ($cur !== null && $cur['client'] !== '' && count($rows) < MAX_ROWS) {
        $rows[] = $cur;
    }
    $cur = null;
};
foreach (preg_split('/\r?\n/', $text) as $line) {
    $t = trim($line);
    if (strpos($t, 'Connection:') === 0) {
        $flush();
        $cur = ['client' => '', 'user' => '-', 'uri' => '', 'start' => 0, 'bytes' => 0];
        continue;
    }
    if ($cur === null) {
        continue;
    }
    if (preg_match('/^remote:\s*(\S+)$/', $t, $m)) {
        // "1.2.3.4:5678" or "[::1]:5678"
        $addr = $m[1];
        if (preg_match('/^\[([0-9a-fA-F:.]+)\](:[0-9]+)?$/', $addr, $mm)) {
            $addr = $mm[1];
        } elseif (substr_count($addr, ':') == 1) {
            $addr = explode(':', $addr)[0];
        }
        $cur['client'] = $addr;
    } elseif (preg_match('/^FD\s+[0-9-]+,\s*read\s+([0-9]+),\s*wrote\s+([0-9]+)/', $t, $m)) {
        // bytes of the client connection (tunnels have no out.size)
        $cur['bytes'] = max($cur['bytes'], (int)$m[2]);
    } elseif (preg_match('/^uri\s+(\S+)/', $t, $m)) {
        $cur['uri'] = $m[1];
    } elseif (preg_match('/out\.size\s+([0-9]+)/', $t, $m)) {
        $cur['bytes'] = max($cur['bytes'], (int)$m[1]);
    } elseif (preg_match('/^start\s+([0-9]+(\.[0-9]+)?)/', $t, $m)) {
        $cur['start'] = (float)$m[1];
    } elseif (preg_match('/^username\s+(\S+)/', $t, $m)) {
        $cur['user'] = $m[1];
    }
}
$flush();
echo json_encode(['status' => 'ok', 'rows' => $rows], JSON_INVALID_UTF8_SUBSTITUTE) . "\n";
