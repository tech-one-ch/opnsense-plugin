<?php

/*
 * OIDC Login: format and membership rules of the user mapping. Plain PHP (no OPNsense dependency), so the unit
 * tests (tests/run.php) run anywhere.
 */

namespace OPNsense\OIDCLogin;

class Rules
{
    /**
     * Subject (sub claim): 1 to 255 printable ASCII characters. The D modifier matters: without it "$" also matches
     * before a final line break.
     */
    public static function validSubject($subject)
    {
        return is_string($subject) && preg_match('/^[\x21-\x7e]{1,255}$/D', $subject) === 1;
    }

    /**
     * Name usable for a local user: a plain name (32 characters) or an e-mail address (64 characters).
     */
    public static function validUsername($username)
    {
        if (!is_string($username)) {
            return false;
        }
        return preg_match('/^[a-zA-Z0-9._-]{1,32}$/D', $username) === 1 ||
            (strlen($username) <= 64 && preg_match('/^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/Di', $username) === 1);
    }

    /**
     * Groups of the claim that are exactly (same case) the name of one of the local groups. At the provider "Admins"
     * and "admins" can be two different groups, and the core compares group names without the case.
     * @param array $claimGroups values of the groups claim
     * @param array $localGroups local group names
     * @return array
     */
    public static function exactGroups(array $claimGroups, array $localGroups)
    {
        $result = [];
        foreach ($claimGroups as $group) {
            if (is_string($group) && in_array($group, $localGroups, true) && !in_array($group, $result, true)) {
                $result[] = $group;
            }
        }
        return $result;
    }

    /**
     * Groups a user id is a member of, other than the groups to keep. The core leaves the id of a deleted user in
     * the member list of its groups and gives the same id to the next user: a new user must only be in the groups
     * this plugin gave.
     * @param array $groups group name => list of member user ids
     * @param string $uid user id
     * @param array $keep group names to keep (case ignored, as the core does)
     * @return array group names
     */
    public static function foreignGroups(array $groups, $uid, array $keep)
    {
        $keep = array_map('strtolower', $keep);
        $result = [];
        foreach ($groups as $name => $members) {
            if (in_array((string)$uid, array_map('strval', (array)$members), true) &&
                !in_array(strtolower((string)$name), $keep, true)) {
                $result[] = (string)$name;
            }
        }
        return $result;
    }

    /**
     * State of a binding against the local users.
     * @param string $boundUuid uuid of the local user recorded in the binding ('' when not recorded yet)
     * @param string|null $userUuid uuid of the local user with the bound name (null: no such user)
     * @return string ok, pending (nothing recorded yet) or orphan (the bound user was deleted or replaced)
     */
    public static function bindingState($boundUuid, $userUuid)
    {
        if ((string)$boundUuid === '') {
            return 'pending';
        }
        return $userUuid !== null && (string)$userUuid === (string)$boundUuid ? 'ok' : 'orphan';
    }
}
