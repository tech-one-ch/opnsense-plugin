<?php

namespace OPNsense\ProxyPolicies\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\ProxyPolicies\L10n;

/**
 * Activity reports over the decision log and its rotated files (scripts/proxypolicies/report.php). Read-only.
 */
class ReportsController extends ApiControllerBase
{
    /**
     * GET reports/get: period (24h|7d|30d), network (interface, optional = all networks).
     */
    public function getAction()
    {
        $period = (string)$this->request->get('period');
        $period = in_array($period, ['24h', '7d', '30d'], true) ? $period : '24h';
        $network = strtolower(trim((string)$this->request->get('network')));
        $network = preg_match('/^[a-z0-9_]{1,32}$/', $network) && $network !== 'all' ? $network : 'all';

        $res = json_decode(trim((new Backend())->configdRun("proxypolicies report {$period} {$network}")), true);
        if (!is_array($res) || !isset($res['totals'])) {
            return ['status' => 'failed', 'message' => L10n::t('Could not build the report (configd did not answer).')];
        }
        foreach ($res['per_network'] as $i => $n) {
            if ($n['network'] === 'other') {
                $res['per_network'][$i]['network'] = L10n::t('Other (not a managed network)');
            }
        }
        return $res;
    }
}
