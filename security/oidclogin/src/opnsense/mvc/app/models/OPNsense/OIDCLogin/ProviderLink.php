<?php

/*
 * OIDC Login: login page link of a provider. Listed (as an authentication server of System > Settings >
 * Administration) when enabled; the link is only shown when the provider is selected there.
 */

namespace OPNsense\OIDCLogin;

use OPNsense\Auth\SSOProviders\Provider;

class ProviderLink extends Provider
{
    public $visible;

    public function renderLink()
    {
        if (empty($this->visible)) {
            return '';
        }
        return parent::renderLink();
    }
}
