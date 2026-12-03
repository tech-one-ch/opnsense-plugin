<?php

namespace OPNsense\ProxyPolicies\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\ProxyPolicies\Categories;
use OPNsense\ProxyPolicies\L10n;
use OPNsense\ProxyPolicies\ProxyPolicies;

/**
 * Catalog of public domain lists (categories): list, and add one as a downloaded domain list.
 */
class CategoriesController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'proxypolicies';
    protected static $internalModelClass = '\OPNsense\ProxyPolicies\ProxyPolicies';

    /**
     * GET categories/list: {rows: [{id, name, description, url, size, kind, installed}]} (size = approximate entries; kind
     * block = downloaded block-list, allow = built-in list of services to allow, url empty).
     */
    public function listAction()
    {
        $mdl = $this->getModel();
        $rows = [];
        foreach (Categories::catalog() as $cat) {
            $cat['installed'] = Categories::installed($mdl, $cat) !== null;
            $rows[] = $cat;
        }
        return ['rows' => $rows];
    }

    /**
     * POST categories/add: id. Creates a domain list with the URL of the category (refresh 24 h, subdomains included).
     */
    public function addAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'message' => L10n::t('Use POST.')];
        }
        $mdl = $this->getModel();
        list($uuid, $error, $existed) = Categories::addList($mdl, (string)$this->request->getPost('id'));
        if ($error !== null) {
            return ['status' => 'failed', 'message' => $error];
        }
        $cat = Categories::catalog()[(string)$this->request->getPost('id')];
        if ($existed) {
            return ['status' => 'ok', 'uuid' => $uuid, 'message' => L10n::t('This category is already installed as a domain list.')];
        }
        $errors = Categories::validationErrors($mdl);
        if ($errors !== '') {
            return ['status' => 'failed', 'message' => $errors];
        }
        $this->save(false, true);
        if ($cat['id'] === 'windows_essentials') {
            return ['status' => 'ok', 'uuid' => $uuid, 'message' => L10n::t('Domain list and exception created for every network: click Apply.')];
        }
        if ($cat['url'] === '') {
            return ['status' => 'ok', 'uuid' => $uuid, 'message' => L10n::t('Domain list created: use it in an allow rule, then click Apply.')];
        }
        return ['status' => 'ok', 'uuid' => $uuid, 'message' => L10n::t('Domain list created: use it in a rule, then click Apply (it is downloaded on Apply, then every 24 hours).')];
    }
}
