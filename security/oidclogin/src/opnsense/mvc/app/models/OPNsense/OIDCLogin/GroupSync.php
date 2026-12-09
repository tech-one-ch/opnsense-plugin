<?php

/*
 * OIDC Login: local user creation and group membership from the groups claim, with the code the core uses for
 * LDAP (OPNsense\Auth\Base::setGroupMembership(): "auth add user" through configd, audit of each change).
 */

namespace OPNsense\OIDCLogin;

use OPNsense\Core\Backend;
use OPNsense\Core\Config;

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
        /* only claim values that are exactly a synchronized group (the core compares without the case) */
        $claimGroups = Rules::exactGroups($claimGroups, $syncGroups);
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

    /**
     * Remove a user from every local group other than the groups to keep (see Rules::foreignGroups()).
     * @param string $username local user name
     * @param array $keep group names to keep
     * @return array names of the groups the user was removed from
     */
    public function stripForeign($username, array $keep)
    {
        $removed = [];
        $cnf = Config::getInstance()->lock(true)->object();
        try {
            $user = $this->getUser($username);
            if ($user === null || (string)$user->uid === '') {
                return [];
            }
            $uid = (string)$user->uid;
            $members = [];
            foreach ($cnf->system->group ?? [] as $group) {
                $members[(string)$group->name] = array_values(array_filter(explode(',', implode(',', (array)$group->member)), 'strlen'));
            }
            $removed = Rules::foreignGroups($members, $uid, $keep);
            if (empty($removed)) {
                return [];
            }
            foreach ($cnf->system->group as $group) {
                if (in_array((string)$group->name, $removed, true)) {
                    $left = array_values(array_diff($members[(string)$group->name], [$uid]));
                    unset($group->member);
                    $group->addChild('member', implode(',', $left));
                    syslog(LOG_NOTICE, sprintf('User: policy change for %s unlink group %s (os-oidclogin: stale member id %s)',
                        $username, (string)$group->name, $uid));
                }
            }
            Config::getInstance()->save();
        } finally {
            Config::getInstance()->unlock();
        }
        (new Backend())->configdpRun('auth user changed', [$username]);
        return $removed;
    }
}
