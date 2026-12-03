<?php

namespace OPNsense\ProxyPolicies\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Config;
use OPNsense\ProxyPolicies\Categories;
use OPNsense\ProxyPolicies\L10n;

/**
 * Setup wizard: one network with its policy (and its rule, domain lists of categories) created in one save.
 */
class WizardController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'proxypolicies';
    protected static $internalModelClass = '\OPNsense\ProxyPolicies\ProxyPolicies';

    const UUID_RE = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/';

    private static function csv($value)
    {
        return array_values(array_unique(array_filter(array_map('trim', explode(',', (string)$value)), 'strlen')));
    }

    /**
     * POST wizard/apply: interface, mode (transparent|explicit|both), policy (whitelist|blacklist|learn), lists (csv
     * uuids), categories (csv ids), auth (none|kerberos), address (uuid or empty), wpad (0|1).
     * whitelist = default Deny + an Allow rule with the lists; blacklist = default Allow + a Deny rule with the lists
     * and the categories; learn = default "Allow and log". Nothing is saved when anything is invalid.
     */
    public function applyAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'message' => L10n::t('Use POST.')];
        }
        $p = function ($name) {
            return trim((string)$this->request->getPost($name));
        };
        $interface = $p('interface');
        $mode = $p('mode');
        $policy = $p('policy');
        $auth = $p('auth') ?: 'none';
        $address = $p('address');
        $wpad = $p('wpad') === '1' ? '1' : '0';
        $lists = self::csv($p('lists'));
        $categories = self::csv($p('categories'));

        if (!preg_match('/^[a-z0-9_]{1,32}$/', $interface) || $interface === 'lo0'
            || empty(Config::getInstance()->object()->interfaces->$interface)) {
            return ['status' => 'failed', 'message' => L10n::t('Choose an interface.')];
        }
        if (!in_array($mode, ['transparent', 'explicit', 'both'], true)) {
            return ['status' => 'failed', 'message' => L10n::t('Choose a proxy mode.')];
        }
        if (!in_array($policy, ['whitelist', 'blacklist', 'learn'], true)) {
            return ['status' => 'failed', 'message' => L10n::t('Choose a policy: allow-list, block-list or learning mode.')];
        }
        if (!in_array($auth, ['none', 'kerberos'], true)) {
            return ['status' => 'failed', 'message' => L10n::t('Choose an authentication.')];
        }
        $mdl = $this->getModel();
        foreach ($mdl->networks->network->iterateItems() as $net) {
            if ((string)$net->interface === $interface) {
                return ['status' => 'failed', 'message' => L10n::t('This interface already has a proxy mode.')];
            }
        }
        foreach ($lists as $uuid) {
            if (!preg_match(self::UUID_RE, $uuid) || $mdl->getNodeByReference('domainlists.domainlist.' . $uuid) === null) {
                return ['status' => 'failed', 'message' => L10n::t('A selected domain list does not exist (any more).')];
            }
        }
        if ($address !== '' && (!preg_match(self::UUID_RE, $address) || $mdl->getNodeByReference('addresses.address.' . $address) === null)) {
            return ['status' => 'failed', 'message' => L10n::t('The selected explicit proxy address does not exist (any more).')];
        }
        $catalog = Categories::catalog();
        foreach ($categories as $id) {
            if (!isset($catalog[$id]) || $catalog[$id]['kind'] !== 'block') {
                return ['status' => 'failed', 'message' => L10n::t('Unknown category.')];
            }
        }
        if ($policy !== 'blacklist' && !empty($categories)) {
            return ['status' => 'failed', 'message' => L10n::t('Categories are block-lists: use them with the block-list policy.')];
        }
        if ($policy === 'whitelist' && empty($lists)) {
            return ['status' => 'failed', 'message' => L10n::t('Allow-list policy: select at least one domain list of allowed sites.')];
        }

        // the network (block options: model defaults)
        $net = $mdl->networks->network->add();
        $net_uuid = $net->getAttribute('uuid');
        $net->enabled = '1';
        $net->interface = $interface;
        $net->mode = $mode;
        $net->default_action = ['whitelist' => 'deny', 'blacklist' => 'allow', 'learn' => 'learn'][$policy];
        $net->auth = $auth;
        $net->explicit_address = $address;
        $net->wpad = $wpad;
        $net->description = 'Setup wizard';

        // block-list: one downloaded domain list per category
        foreach ($categories as $id) {
            list($uuid, $error) = Categories::addList($mdl, $id);
            if ($error !== null) {
                return ['status' => 'failed', 'message' => $error];
            }
            if (!in_array($uuid, $lists)) {
                $lists[] = $uuid;
            }
        }

        $rules = [];
        if ($policy !== 'learn' && !empty($lists)) {
            $max = 0;
            foreach ($mdl->rules->rule->iterateItems() as $r) {
                $max = max($max, (int)(string)$r->sequence);
            }
            $rule = $mdl->rules->rule->add();
            $rule->enabled = '1';
            $rule->sequence = (string)min(99999, (intdiv($max, 10) + 1) * 10);
            $rule->action = $policy === 'whitelist' ? 'allow' : 'deny';
            $rule->mode = 'both';
            $rule->networks = $net_uuid;
            $rule->domainlists = implode(',', $lists);
            $rule->any_destination = '0';
            $rule->description = $policy === 'whitelist' ? 'Setup wizard: allowed sites' : 'Setup wizard: blocked sites';
            $rules[] = $rule->getAttribute('uuid');
        }

        $errors = Categories::validationErrors($mdl);
        if ($errors !== '') {
            return ['status' => 'failed', 'message' => L10n::t('Nothing was saved:') . "\n" . $errors];
        }
        $this->save(false, true);
        return ['status' => 'ok', 'network' => $net_uuid, 'rules' => $rules,
            'message' => L10n::t('Network created. Check it in the Networks and Rules pages, then click Apply.')];
    }
}
