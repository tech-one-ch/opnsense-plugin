<?php

/*
 * Proxy Policies: decision log helpers shared by the log viewer, the live log, the open connections view and the
 * reports. Log format (Generator, logformat "proxypolicies"):
 *   %ts.%03tu %>a %Ss/%>Hs %rm %ru %{proxypolicies}note %ssl::>sni %<st %un
 * Every value after the time comes from clients (URL, Host, SNI, user name): it is sanitised here, never trusted.
 */

namespace OPNsense\ProxyPolicies;

class LogReader
{
    const LOG = '/var/log/squid/proxypolicies.log';

    /**
     * Split one raw log line into the raw row used everywhere:
     * [time, client, status, method, url, decision, sni, bytes, user], or null for a malformed line.
     */
    public static function parseLine($line)
    {
        $f = preg_split('/\s+/', trim((string)$line));
        if (count($f) < 8 || !is_numeric($f[0])) {
            return null;
        }
        return [(float)$f[0], $f[1], $f[2], $f[3], $f[4], $f[5], $f[6], (int)$f[7], $f[8] ?? '-'];
    }

    /**
     * Decision reference (as written in the log) -> readable label.
     * @param array|null $ctx Generator::context() when already built
     */
    public static function refLabels($ctx = null)
    {
        $ctx = $ctx ?? Generator::context();
        $labels = [
            'safety' => L10n::t('Safety check (firewall itself, other network, port or method)'),
            'tls' => L10n::t('HTTPS connection opened, waiting for the name (SNI)'),
            'final' => L10n::t('No match (final deny)'),
            'doh' => L10n::t('DNS over HTTPS service blocked'),
            'sni' => L10n::t('Name does not match the contacted address'),
            'auth' => L10n::t('Not authenticated (Active Directory)'),
            'internal' => L10n::t('Internal destination (other network) blocked'),
            'temp' => L10n::t('Temporary access'),
        ];
        foreach ($ctx['rules'] as $r) {
            $labels['r_' . substr(str_replace('-', '', $r['uuid']), 0, 12)] = sprintf(L10n::t('Rule %s'), $r['sequence'])
                . ($r['description'] !== '' ? ': ' . $r['description'] : '');
        }
        foreach ($ctx['networks'] as $n) {
            $labels['n_' . $n['if']] = sprintf(L10n::t('Default action of %s'), $n['label']);
        }
        foreach ($ctx['bypasses'] as $b) {
            $labels['e_' . substr(str_replace('-', '', $b['uuid']), 0, 12)] = sprintf(L10n::t('Exception: %s'), $b['label']);
        }
        return $labels;
    }

    /**
     * User name from the log or the cache manager (Kerberos sAMAccountName): plain characters only, else ''.
     */
    public static function cleanUser($user)
    {
        $user = strtolower((string)$user);
        return ($user !== '-' && preg_match('/^[a-z0-9._$@-]{1,104}$/', $user)) ? $user : '';
    }

    /**
     * Host name / address from client data: lower case, no brackets, plain characters only, else ''.
     */
    public static function cleanHost($host)
    {
        $host = strtolower(trim((string)$host, '[]'));
        return preg_match('/^[a-z0-9._:-]{1,253}$/', $host) ? $host : '';
    }

    /**
     * URL from client data: at most 500 printable ASCII characters (others replaced by "?").
     */
    public static function cleanUrl($url)
    {
        return preg_replace('/[^\x21-\x7e]/', '?', substr((string)$url, 0, 500));
    }

    /**
     * Host of a URL (absolute URL or CONNECT authority "host:port"), not sanitised.
     */
    public static function urlHost($url)
    {
        $h = parse_url(strpos($url, '://') === false ? 'http://' . $url : $url, PHP_URL_HOST);
        return $h ?: $url;
    }

    /**
     * Normalise one raw log row: host (SNI, else URL host), verdict, reference, label.
     * Same keys and sanitising as the service/log endpoint.
     */
    public static function entry(array $row, array $labels)
    {
        list($ts, $client, $status, $method, $url, $note, $sni, $bytes) = $row;
        $user = self::cleanUser($row[8] ?? '-');
        $verdict = '';
        $ref = '';
        if ($note !== '-' && strpos($note, ':') !== false) {
            // several annotations are comma separated: the last one is the final decision
            $parts = explode(',', $note);
            list($verdict, $ref) = explode(':', end($parts), 2);
        }
        // annotation values are ours, but keep only the expected characters
        $verdict = preg_match('/^(allow|deny|learn)$/', $verdict) ? $verdict : '';
        $ref = preg_match('/^[A-Za-z0-9_.-]{1,64}$/', $ref) ? $ref : '';
        if ($verdict === '' && strpos($status, 'TCP_DENIED') === 0) {
            $verdict = 'deny';
        }
        if ($ref === '' && substr($status, -4) === '/407') {
            // authentication requested (Kerberos challenge): the request is refused until the client sends a ticket
            $ref = 'auth';
        }
        $host = $sni !== '-' ? $sni : '';
        if ($host === '') {
            $host = self::urlHost($url);
        }
        // values below come from clients (SNI, Host, URL): keep only plain characters
        $host = self::cleanHost($host);
        $url = self::cleanUrl($url);
        $client = filter_var($client, FILTER_VALIDATE_IP) ? $client : '?';
        return [
            'time' => date('Y-m-d H:i:s', (int)$ts), 'ts' => $ts, 'client' => $client, 'status' => preg_replace('/[^A-Z_\/0-9]/', '', $status),
            'method' => preg_replace('/[^A-Z_]/', '', $method), 'url' => $url, 'host' => $host, 'bytes' => (int)$bytes, 'user' => $user,
            'verdict' => $verdict === '' ? '-' : $verdict, 'ref' => $ref,
            'rule' => $labels[$ref] ?? ($ref !== '' ? $ref : '-'),
        ];
    }

    /**
     * Filters of the log viewers: client (exact IP), verdict (allow|deny|learn), user (substring), q (text in
     * host/url/client/user/rule). Values are already trimmed / lower case where needed.
     */
    public static function matches(array $e, $client, $verdict, $user, $q)
    {
        if ($client !== '' && $e['client'] !== $client) {
            return false;
        }
        if (in_array($verdict, ['allow', 'deny', 'learn']) && $e['verdict'] !== $verdict) {
            return false;
        }
        if ($user !== '' && strpos($e['user'], $user) === false) {
            return false;
        }
        if ($q !== '' && strpos(strtolower($e['host'] . ' ' . $e['url'] . ' ' . $e['client'] . ' ' . $e['user'] . ' ' . $e['rule']), $q) === false) {
            return false;
        }
        return true;
    }

    /**
     * Normalise one open connection from the cache manager (active.php): same sanitising as the log.
     * @param array $c raw {client, user, uri, start, bytes}
     * @return array|null {client,user,method,url,host,started,elapsed,bytes}
     */
    public static function activeEntry(array $c, $now = null)
    {
        $now = $now ?? microtime(true);
        $client = (string)($c['client'] ?? '');
        if (!filter_var($client, FILTER_VALIDATE_IP) || $client === '127.0.0.1' || $client === '::1') {
            // the cache manager request itself (and anything unexpected)
            return null;
        }
        $uri = (string)($c['uri'] ?? '');
        $start = is_numeric($c['start'] ?? null) ? (float)$c['start'] : 0.0;
        // CONNECT (explicit HTTPS / intercepted TLS) = "host:port", plain HTTP = absolute URL
        $method = preg_match('/^[^\/]+:[0-9]{1,5}$/', $uri) ? 'CONNECT' : (preg_match('/^[a-z]+:\/\//i', $uri) ? 'HTTP' : '-');
        return [
            'client' => $client,
            'user' => self::cleanUser($c['user'] ?? '-'),
            'method' => $method,
            'url' => self::cleanUrl($uri),
            'host' => self::cleanHost(self::urlHost($uri)),
            'started' => $start > 0 ? date('Y-m-d H:i:s', (int)$start) : '',
            'elapsed' => $start > 0 ? max(0, (int)round($now - $start)) : 0,
            'bytes' => max(0, (int)($c['bytes'] ?? 0)),
        ];
    }
}
