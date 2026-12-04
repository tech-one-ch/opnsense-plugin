<?php

namespace OPNsense\ProxyPolicies\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Base\UserException;
use OPNsense\ProxyPolicies\L10n;

class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'proxypolicies';
    protected static $internalModelClass = '\OPNsense\ProxyPolicies\ProxyPolicies';

    /**
     * Refuse to delete an item still referenced elsewhere: an orphan reference would silently drop
     * the rule using it (dangerous for deny rules).
     * @param string $uuid item to delete
     * @param string $path array of referencing items (e.g. rules.rule)
     * @param string $field relation field in those items
     * @param string $what label of the referencing items
     */
    private function assertUnused($uuid, $path, $field, $what)
    {
        $users = [];
        $node = $this->getModel();
        foreach (explode('.', $path) as $step) {
            $node = $node->$step;
        }
        foreach ($node->iterateItems() as $item) {
            if (in_array($uuid, explode(',', (string)$item->$field))) {
                $label = (string)$item->description;
                if ($label === '' && isset($item->destination)) {
                    $label = (string)$item->destination;
                }
                if ($label === '' && isset($item->interface)) {
                    $label = (string)$item->interface;
                }
                // free text (description) shown in the GUI error dialog: escape it
                $users[] = htmlspecialchars($label !== '' ? $label : $item->getAttribute('uuid'), ENT_QUOTES, 'UTF-8', false);
            }
        }
        if (!empty($users)) {
            throw new UserException(
                sprintf(L10n::t('Still used by %s: %s. Remove it there first.'), $what, implode(', ', $users)),
                L10n::t('Item in use')
            );
        }
    }

    /* whole model (General tab): translated option lists and validation messages */
    public function getAction()
    {
        if (!$this->fullPrivilege()) {
            return $this->forbidden();
        }
        return L10n::api(parent::getAction());
    }

    public function setAction()
    {
        if (!$this->fullPrivilege()) {
            return $this->forbidden();
        }
        return L10n::api(parent::setAction());
    }

    /**
     * The whole model (general settings, block page, Active Directory) needs the full privilege. Checked here as
     * well as in the ACL: the router reads several spellings of an action name (get_, _get) as the same action,
     * and the "policy" privilege must never reach these two through a pattern meant for the per-item endpoints.
     */
    private function fullPrivilege()
    {
        $acl = new \OPNsense\Core\ACL();
        return $acl->isPageAccessible((string)$this->logged_in_user, '/api/proxypolicies/settings/set')
            && $acl->isPageAccessible((string)$this->logged_in_user, '/api/proxypolicies/settings/get');
    }

    private function forbidden()
    {
        $this->response->setStatusCode(403, 'Forbidden');
        return ['status' => 'failed', 'message' => L10n::t('These settings need the "Proxy: all pages" privilege.')];
    }

    /* networks (interface + proxy mode) */
    public function searchNetworkAction()
    {
        return L10n::api($this->searchBase('networks.network', null, 'interface'));
    }

    public function getNetworkAction($uuid = null)
    {
        return L10n::api($this->getBase('network', 'networks.network', $uuid));
    }

    public function addNetworkAction()
    {
        return L10n::api($this->addBase('network', 'networks.network'));
    }

    public function setNetworkAction($uuid)
    {
        return L10n::api($this->setBase('network', 'networks.network', $uuid));
    }

    public function delNetworkAction($uuid)
    {
        $this->assertUnused($uuid, 'rules.rule', 'networks', L10n::t('rules'));
        $this->assertUnused($uuid, 'bypasses.bypass', 'networks', L10n::t('bypass entries'));
        return L10n::api($this->delBase('networks.network', $uuid));
    }

    public function toggleNetworkAction($uuid, $enabled = null)
    {
        return L10n::api($this->toggleBase('networks.network', $uuid, $enabled));
    }

    /* bypass destinations */
    public function searchBypassAction()
    {
        return L10n::api($this->searchBase('bypasses.bypass', null, 'destination'));
    }

    public function getBypassAction($uuid = null)
    {
        return L10n::api($this->getBase('bypass', 'bypasses.bypass', $uuid));
    }

    public function addBypassAction()
    {
        return L10n::api($this->addBase('bypass', 'bypasses.bypass'));
    }

    public function setBypassAction($uuid)
    {
        return L10n::api($this->setBase('bypass', 'bypasses.bypass', $uuid));
    }

    public function delBypassAction($uuid)
    {
        return L10n::api($this->delBase('bypasses.bypass', $uuid));
    }

    public function toggleBypassAction($uuid, $enabled = null)
    {
        return L10n::api($this->toggleBase('bypasses.bypass', $uuid, $enabled));
    }

    /* client groups */
    public function searchClientAction()
    {
        return L10n::api($this->searchBase('clients.client', null, 'name'));
    }

    public function getClientAction($uuid = null)
    {
        return L10n::api($this->getBase('client', 'clients.client', $uuid));
    }

    public function addClientAction()
    {
        return L10n::api($this->addBase('client', 'clients.client'));
    }

    public function setClientAction($uuid)
    {
        return L10n::api($this->setBase('client', 'clients.client', $uuid));
    }

    public function delClientAction($uuid)
    {
        $this->assertUnused($uuid, 'rules.rule', 'clients', L10n::t('rules'));
        $this->assertUnused($uuid, 'networks.network', 'auth_exempt', L10n::t('networks'));
        return L10n::api($this->delBase('clients.client', $uuid));
    }

    public function toggleClientAction($uuid, $enabled = null)
    {
        return L10n::api($this->toggleBase('clients.client', $uuid, $enabled));
    }

    /* domain lists */
    public function searchDomainListAction()
    {
        return L10n::api($this->searchBase('domainlists.domainlist', null, 'name'));
    }

    public function getDomainListAction($uuid = null)
    {
        return L10n::api($this->getBase('domainlist', 'domainlists.domainlist', $uuid));
    }

    public function addDomainListAction()
    {
        return L10n::api($this->addBase('domainlist', 'domainlists.domainlist'));
    }

    public function setDomainListAction($uuid)
    {
        return L10n::api($this->setBase('domainlist', 'domainlists.domainlist', $uuid));
    }

    public function delDomainListAction($uuid)
    {
        $this->assertUnused($uuid, 'rules.rule', 'domainlists', L10n::t('rules'));
        $this->assertUnused($uuid, 'bypasses.bypass', 'domainlists', L10n::t('bypass entries'));
        return L10n::api($this->delBase('domainlists.domainlist', $uuid));
    }

    public function toggleDomainListAction($uuid, $enabled = null)
    {
        return L10n::api($this->toggleBase('domainlists.domainlist', $uuid, $enabled));
    }

    /* shared explicit proxy addresses (Settings tab) */
    public function searchAddressAction()
    {
        return L10n::api($this->searchBase('addresses.address', null, 'name'));
    }

    public function getAddressAction($uuid = null)
    {
        return L10n::api($this->getBase('address', 'addresses.address', $uuid));
    }

    public function addAddressAction()
    {
        return L10n::api($this->addBase('address', 'addresses.address'));
    }

    public function setAddressAction($uuid)
    {
        return L10n::api($this->setBase('address', 'addresses.address', $uuid));
    }

    public function delAddressAction($uuid)
    {
        $this->assertUnused($uuid, 'networks.network', 'explicit_address', L10n::t('networks'));
        return L10n::api($this->delBase('addresses.address', $uuid));
    }

    public function toggleAddressAction($uuid, $enabled = null)
    {
        return L10n::api($this->toggleBase('addresses.address', $uuid, $enabled));
    }

    /* schedules */
    public function searchScheduleAction()
    {
        return L10n::api($this->searchBase('schedules.schedule', null, 'name'));
    }

    public function getScheduleAction($uuid = null)
    {
        return L10n::api($this->getBase('schedule', 'schedules.schedule', $uuid));
    }

    public function addScheduleAction()
    {
        return L10n::api($this->addBase('schedule', 'schedules.schedule'));
    }

    public function setScheduleAction($uuid)
    {
        return L10n::api($this->setBase('schedule', 'schedules.schedule', $uuid));
    }

    public function delScheduleAction($uuid)
    {
        $this->assertUnused($uuid, 'rules.rule', 'schedule', L10n::t('rules'));
        return L10n::api($this->delBase('schedules.schedule', $uuid));
    }

    public function toggleScheduleAction($uuid, $enabled = null)
    {
        return L10n::api($this->toggleBase('schedules.schedule', $uuid, $enabled));
    }

    /* rules */
    public function searchRuleAction()
    {
        return L10n::api($this->searchBase('rules.rule', null, 'sequence'));
    }

    public function getRuleAction($uuid = null)
    {
        return L10n::api($this->getBase('rule', 'rules.rule', $uuid));
    }

    public function addRuleAction()
    {
        return L10n::api($this->addBase('rule', 'rules.rule'));
    }

    public function setRuleAction($uuid)
    {
        return L10n::api($this->setBase('rule', 'rules.rule', $uuid));
    }

    public function delRuleAction($uuid)
    {
        return L10n::api($this->delBase('rules.rule', $uuid));
    }

    public function toggleRuleAction($uuid, $enabled = null)
    {
        return L10n::api($this->toggleBase('rules.rule', $uuid, $enabled));
    }

    /**
     * Append entries to a domain list (log viewer / learning mode). POST list (uuid), entries (one per line).
     */
    public function addToListAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $uuid = (string)$this->request->getPost('list');
        $mdl = $this->getModel();
        $node = $mdl->getNodeByReference('domainlists.domainlist.' . $uuid);
        if ($node === null) {
            return ['result' => 'failed', 'message' => L10n::t('Domain list not found.')];
        }
        $current = \OPNsense\ProxyPolicies\Generator::parseDomains((string)$node->domains);
        $added = [];
        foreach (\OPNsense\ProxyPolicies\Generator::parseDomains((string)$this->request->getPost('entries')) as $entry) {
            if (!in_array($entry, $current)) {
                $current[] = $entry;
                $added[] = $entry;
            }
        }
        if (empty($added)) {
            return ['result' => 'saved', 'added' => []];
        }
        $node->domains = implode("\n", $current);
        $result = L10n::api($this->validate());
        if (!empty($result['validations'])) {
            return ['result' => 'failed', 'message' => implode("\n", array_map(function ($v) {
                return is_array($v) ? implode("\n", $v) : $v;
            }, $result['validations']))];
        }
        $this->save();
        return ['result' => 'saved', 'added' => $added];
    }
}
