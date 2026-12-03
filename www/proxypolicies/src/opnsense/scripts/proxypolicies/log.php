#!/usr/local/bin/php
<?php

/*
 * Proxy Policies: read /var/log/squid/proxypolicies.log as JSON. The log directory is only readable by squid/root, hence
 * this helper (run as root by configd). Rows = [time, client, status, method, url, decision, sni, bytes, user]
 * (user = '-' before 2.6), oldest first.
 *
 *   log.php N                    ("proxypolicies log N")   last N lines: JSON array of rows
 *   log.php tail OFFSET LIMIT    ("proxypolicies tail OFFSET LIMIT") incremental reading for the live log:
 *       {"rows": [...], "offset": <byte offset to ask next time>, "size": <file size>}
 *       OFFSET 0 = the last LIMIT lines; OFFSET > size (log rotated) = the last LIMIT lines of the new file;
 *       otherwise the complete lines written since OFFSET (at most LIMIT, the newest ones).
 *
 * Keep the parsing in sync with LogReader::parseLine (this script stays standalone: no framework, fast).
 */

const LOG_FILE = '/var/log/squid/proxypolicies.log';
const MAX_READ = 8388608;   // never read more than 8 MB per call

function parse_line($line)
{
    $f = preg_split('/\s+/', trim($line));
    if (count($f) < 8 || !is_numeric($f[0])) {
        return null;
    }
    return [(float)$f[0], $f[1], $f[2], $f[3], $f[4], $f[5], $f[6], (int)$f[7], $f[8] ?? '-'];
}

/**
 * Complete lines between $from and $size. A first partial line is dropped when $from is not a line start
 * ($drop_first); a last line without "\n" is left for the next call.
 * @return array [lines, offset after the last complete line]
 */
function read_lines($fh, $from, $size, $drop_first)
{
    if ($size <= $from) {
        return [[], $from];
    }
    fseek($fh, $from);
    $data = fread($fh, $size - $from);
    if ($data === false || $data === '') {
        return [[], $from];
    }
    $last_nl = strrpos($data, "\n");
    if ($last_nl === false) {
        return [[], $from];
    }
    $end = $from + $last_nl + 1;
    $lines = explode("\n", substr($data, 0, $last_nl));
    if ($drop_first) {
        array_shift($lines);
    }
    return [$lines, $end];
}

/**
 * Last $limit complete lines of the file (reads a growing chunk from the end).
 */
function last_lines($fh, $size, $limit)
{
    $chunk = max(65536, $limit * 400);
    while (true) {
        $from = max(0, $size - $chunk);
        list($lines, $end) = read_lines($fh, $from, $size, $from > 0);
        if (count($lines) >= $limit || $from == 0 || $chunk >= MAX_READ) {
            return [array_slice($lines, -$limit), $end];
        }
        $chunk *= 4;
    }
}

function rows_of(array $lines)
{
    $rows = [];
    foreach ($lines as $line) {
        $row = parse_line($line);
        if ($row !== null) {
            $rows[] = $row;
        }
    }
    return $rows;
}

$args = array_slice($argv, 1);
// configd quotes parameters: "proxypolicies log 200" gives one argument, which may hold several words
if (count($args) == 1 && strpos($args[0], ' ') !== false) {
    $args = preg_split('/\s+/', trim($args[0]));
}

if (($args[0] ?? '') === 'tail') {
    $offset = isset($args[1]) && ctype_digit($args[1]) ? (int)$args[1] : 0;
    $limit = isset($args[2]) && ctype_digit($args[2]) ? (int)$args[2] : 200;
    $limit = max(1, min($limit, 5000));
    $result = ['rows' => [], 'offset' => 0, 'size' => 0];
    clearstatcache();
    $fh = is_readable(LOG_FILE) ? @fopen(LOG_FILE, 'r') : false;
    if ($fh !== false) {
        $size = (int)fstat($fh)['size'];
        if ($offset == 0 || $offset > $size) {
            // first call, or the file was rotated (smaller than the last offset): restart from the end
            list($lines, $end) = last_lines($fh, $size, $limit);
        } else {
            $from = max($offset, $size - MAX_READ);
            list($lines, $end) = read_lines($fh, $from, $size, $from != $offset);
            $lines = array_slice($lines, -$limit);
        }
        fclose($fh);
        $result = ['rows' => rows_of($lines), 'offset' => $end, 'size' => $size];
    }
    echo json_encode($result, JSON_INVALID_UTF8_SUBSTITUTE) . "\n";
    exit(0);
}

$n = isset($args[0]) && ctype_digit($args[0]) ? (int)$args[0] : 2000;
$n = max(1, min($n, 50000));
$rows = [];
if (is_readable(LOG_FILE)) {
    $out = [];
    exec('/usr/bin/tail -n ' . $n . ' ' . escapeshellarg(LOG_FILE), $out);
    $rows = rows_of($out);
}
echo json_encode($rows, JSON_INVALID_UTF8_SUBSTITUTE) . "\n";
