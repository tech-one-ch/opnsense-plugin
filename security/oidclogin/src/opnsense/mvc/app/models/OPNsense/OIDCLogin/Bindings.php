<?php

/*
 * OIDC Login: binding of a local user to the subject (sub claim, never reused by the provider) of the provider
 * account that logged in first as this user. Later logins as this user must come from the same subject, so that
 * renaming an account at the provider (user name, e-mail) does not give access to another local user.
 * One provider account maps to one local user. A binding is removed in the GUI to allow a change.
 * A binding also records the uuid of the local user: deleting the user and creating another one with the same name
 * leaves an orphaned binding, refused at login.
 */

namespace OPNsense\OIDCLogin;

use OPNsense\Core\Config;

class Bindings
{
    /**
     * Check the binding of (provider, subject, user name).
     * @param string $provider provider uuid
     * @param string $subject sub claim
     * @param string $username local user name
     * @param string|null $userUuid uuid of the local user with this name (null: no such user yet)
     * @return string "new" when a binding has to be recorded after a successful login, "bound" when it exists for
     *     this local user, "adopt" when it exists by name only (added in advance, or recorded by version 0.1.0):
     *     the local user is then recorded at this login
     */
    public static function check($provider, $subject, $username, $userUuid = null)
    {
        $node = Config::getInstance()->object()->OPNsense->oidclogin->bindings ?? null;
        if ($node === null) {
            return 'new';
        }
        $elsewhere = null;
        $here = false;
        foreach ($node->binding as $binding) {
            if ((string)$binding->provider !== $provider) {
                if (strcasecmp((string)$binding->username, $username) === 0) {
                    $elsewhere = (string)$binding->provider;
                }
                continue;
            }
            if (strcasecmp((string)$binding->username, $username) === 0) {
                $here = true;
            }
            $sameUser = strcasecmp((string)$binding->username, $username) === 0;
            $sameSubject = (string)$binding->subject === $subject;
            if ($sameUser && $sameSubject) {
                /* a binding belongs to one local user, not to its name: after the user was deleted, a new user
                   with the same name is someone else */
                $state = Rules::bindingState((string)$binding->user_uuid, $userUuid);
                if ($state === 'orphan') {
                    throw new OIDCException("the binding of subject {$subject} to local user {$username} is orphaned (" .
                        ($userUuid === null ? 'this local user was deleted' : 'this local user was deleted and created again') .
                        '): delete the binding in System > Access > OIDC Login, or save it again there if this is the same person', 'denied');
                }
                return $state === 'ok' ? 'bound' : 'adopt';
            }
            if ($sameUser) {
                throw new OIDCException("local user {$username} is bound to another account of the provider (subject " .
                    (string)$binding->subject . ", not {$subject}): delete the binding in System > Access > OIDC Login if this is intended", 'denied');
            }
            if ($sameSubject) {
                throw new OIDCException("subject {$subject} is bound to local user " . (string)$binding->username .
                    ", not {$username} (renamed at the provider?): delete the binding in System > Access > OIDC Login if this is intended", 'denied');
            }
        }
        if (!$here && $elsewhere !== null) {
            /* bound through another provider: the same name at this provider may be another person */
            throw new OIDCException("local user {$username} is bound to an account of another provider ({$elsewhere}): " .
                'add a binding for this provider in System > Access > OIDC Login if this is the same person', 'denied');
        }
        return 'new';
    }

    public static function add($provider, $subject, $username, $userUuid)
    {
        Config::getInstance()->lock(true);
        try {
            /* again under the lock (lock() reloads the configuration): another login may have bound it meanwhile */
            if (self::check($provider, $subject, $username, $userUuid) !== 'new') {
                return false;
            }
            $mdl = new OIDCLogin();
            $node = $mdl->bindings->binding->Add();
            $node->provider = $provider;
            $node->subject = $subject;
            $node->username = $username;
            $node->user_uuid = $userUuid;
            $node->created = gmdate('Y-m-d H:i:s') . ' UTC';
            $mdl->serializeToConfig(false, true);
            Config::getInstance()->save();
            return true;
        } finally {
            Config::getInstance()->unlock();
        }
    }

    /**
     * Record the local user of a binding that only has its name (first login after it was added in advance).
     * @return bool true when recorded
     */
    public static function adopt($provider, $subject, $username, $userUuid)
    {
        if ($userUuid === '') {
            return false;
        }
        Config::getInstance()->lock(true);
        try {
            $mdl = new OIDCLogin();
            foreach ($mdl->bindings->binding->iterateItems() as $node) {
                if ((string)$node->provider === $provider && (string)$node->subject === $subject &&
                    strcasecmp((string)$node->username, $username) === 0 && (string)$node->user_uuid === '') {
                    $node->user_uuid = $userUuid;
                    $mdl->serializeToConfig(false, true);
                    Config::getInstance()->save();
                    return true;
                }
            }
            return false;
        } finally {
            Config::getInstance()->unlock();
        }
    }

    /**
     * uuid of the local user with exactly this name, null without one.
     */
    public static function userUuid($username)
    {
        foreach (Config::getInstance()->object()->system->user ?? [] as $user) {
            if ((string)$user->name === (string)$username) {
                return (string)($user->attributes()['uuid'] ?? '');
            }
        }
        return null;
    }
}
