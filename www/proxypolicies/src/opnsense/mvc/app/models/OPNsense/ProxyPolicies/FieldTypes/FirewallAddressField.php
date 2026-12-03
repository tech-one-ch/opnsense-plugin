<?php

/*
 * Proxy Policies: drop-down of the IPv4 addresses of the firewall (static interface addresses + virtual IPs),
 * used to choose the address of a shared explicit proxy. Loopback addresses are left out.
 */

namespace OPNsense\ProxyPolicies\FieldTypes;

use OPNsense\Base\FieldTypes\BaseListField;
use OPNsense\ProxyPolicies\ProxyPolicies;

class FirewallAddressField extends BaseListField
{
    protected $internalIsContainer = false;

    protected function actionPostLoadingEvent()
    {
        $this->internalOptionList = ProxyPolicies::firewallAddresses();
        return parent::actionPostLoadingEvent();
    }
}
