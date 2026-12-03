<?php

namespace OPNsense\ProxyPolicies\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\ProxyPolicies\L10n;
use OPNsense\ProxyPolicies\LogReader;

/**
 * Live log (incremental decision log) and open connections (Squid cache manager). Read-only.
 */
class LogController extends ApiControllerBase
{
    /**
     * GET log/tail: offset (byte offset returned by the previous call, 0 = the last "limit" lines), limit, filters q,
     * client, verdict (allow|deny|learn), user. Returns {rows (newest first, same keys as service/log), offset}.
     */
    public function tailAction()
    {
        $offset = (string)$this->request->get('offset');
        $offset = ctype_digit($offset) ? $offset : '0';
        $limit = max(10, min(2000, (int)($this->request->get('limit') ?? 200)));
        $q = strtolower(trim((string)$this->request->get('q')));
        $client = trim((string)$this->request->get('client'));
        $verdict = (string)$this->request->get('verdict');
        $user = strtolower(trim((string)$this->request->get('user')));

        $res = json_decode(trim((new Backend())->configdRun("proxypolicies tail {$offset} {$limit}")), true);
        if (!is_array($res) || !isset($res['rows']) || !is_array($res['rows'])) {
            return ['status' => 'failed', 'message' => L10n::t('Could not read the decision log (configd did not answer).'),
                'rows' => [], 'offset' => (int)$offset];
        }
        $labels = LogReader::refLabels();
        $out = [];
        foreach (array_reverse($res['rows']) as $row) {
            if (!is_array($row) || count($row) < 8) {
                continue;
            }
            $e = LogReader::entry($row, $labels);
            if ($e['ref'] == 'tls') {
                // transparent HTTPS: the decision is the previous line (SNI known); this one is the data tunnel
                continue;
            }
            if (LogReader::matches($e, $client, $verdict, $user, $q)) {
                $out[] = $e;
            }
        }
        return ['rows' => $out, 'offset' => (int)($res['offset'] ?? 0)];
    }

    /**
     * GET log/active: requests and tunnels open right now (clients only, newest first).
     */
    public function activeAction()
    {
        $res = json_decode(trim((new Backend())->configdRun('proxypolicies active')), true);
        if (!is_array($res)) {
            return ['status' => 'failed', 'message' => L10n::t('Could not read the open connections (configd did not answer).'), 'rows' => []];
        }
        if (($res['status'] ?? '') !== 'ok') {
            return ['status' => 'failed', 'rows' => [],
                'message' => L10n::t('The Squid cache manager does not answer: apply the configuration, then check that Squid is running.')];
        }
        $now = microtime(true);
        $rows = [];
        foreach ($res['rows'] ?? [] as $c) {
            $e = is_array($c) ? LogReader::activeEntry($c, $now) : null;
            if ($e !== null) {
                $rows[] = $e;
            }
        }
        usort($rows, function ($a, $b) {
            return $a['elapsed'] <=> $b['elapsed'];
        });
        return ['rows' => $rows];
    }
}
