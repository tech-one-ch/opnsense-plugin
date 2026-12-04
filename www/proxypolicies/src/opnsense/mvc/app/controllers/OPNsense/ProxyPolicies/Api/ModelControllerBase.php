<?php

namespace OPNsense\ProxyPolicies\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\ProxyPolicies\L10n;

/**
 * Base of the controllers bound to the plugin model. ApiMutableModelControllerBase gives every such controller a
 * "get" and a "set" action on the WHOLE model (general settings, block page, Active Directory): they need the full
 * privilege, whatever controller they are called through (settings, wizard, categories, backup) and however the
 * action name is spelled (the router reads get_, _get and Get as "get"). The privilege patterns (ACL.xml) say the
 * same; this check does not depend on them.
 */
abstract class ModelControllerBase extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'proxypolicies';
    protected static $internalModelClass = '\OPNsense\ProxyPolicies\ProxyPolicies';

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

    protected function fullPrivilege()
    {
        $acl = new \OPNsense\Core\ACL();
        return $acl->isPageAccessible((string)$this->logged_in_user, '/api/proxypolicies/settings/set')
            && $acl->isPageAccessible((string)$this->logged_in_user, '/api/proxypolicies/settings/get');
    }

    protected function forbidden()
    {
        $this->response->setStatusCode(403, 'Forbidden');
        return ['status' => 'failed', 'message' => L10n::t('These settings need the "Proxy: all pages" privilege.')];
    }
}
