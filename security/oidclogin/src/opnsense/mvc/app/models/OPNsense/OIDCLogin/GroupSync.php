<?php

/*
 * OIDC Login: local user creation and group membership from the groups claim, with the code the core uses for
 * LDAP (OPNsense\Auth\Base::setGroupMembership(): "auth add user" through configd, audit of each change).
 */

namespace OPNsense\OIDCLogin;

class GroupSync extends \OPNsense\Auth\Base
{
    /**
     * @param string $username local user name
     * @param array $claimGroups group names of the groups claim
     * @param array $syncGroups local groups managed by this provider (membership follows the claim)
     * @param array $defaultGroups local groups always given
     * @param bool $create create the local user when missing
     */
    public function sync($username, array $claimGroups, array $syncGroups, array $defaultGroups, $create)
    {
        $lower = function ($list) {
            return array_values(array_unique(array_map('strtolower', $list)));
        };
        $syncGroups = $lower($syncGroups);
        $defaultGroups = $lower($defaultGroups);
        if (empty($syncGroups) && empty($defaultGroups)) {
            return;
        }
        /* never an empty scope: the core then manages every local group */
        $scope = !empty($syncGroups) ? $syncGroups : $defaultGroups;
        $memberof = [];
        foreach ($claimGroups as $group) {
            /* the core reads "cn=<name>,..." lines: a name with a comma or a line break cannot be matched */
            if (is_string($group) && $group !== '' && strpbrk($group, ",\r\n") === false) {
                $memberof[] = 'cn=' . $group;
            }
        }
        $this->setGroupMembership($username, implode("\n", $memberof), $scope, (bool)$create, $defaultGroups);
    }
}
