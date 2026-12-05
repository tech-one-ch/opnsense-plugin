<?php

/*
 * OIDC Login: binding of a local user to the subject (sub claim, never reused by the provider) of the provider
 * account that logged in first as this user. Later logins as this user must come from the same subject, so that
 * renaming an account at the provider (user name, e-mail) does not give access to another local user.
 * One provider account maps to one local user. A binding is removed in the GUI to allow a change.
 */

namespace OPNsense\OIDCLogin;

use OPNsense\Core\Config;

class Bindings
{
    /**
     * Check the binding of (provider, subject, user name).
     * @return bool true when a new binding has to be recorded after a successful login
     */
    public static function check($provider, $subject, $username)
    {
        $node = Config::getInstance()->object()->OPNsense->oidclogin->bindings ?? null;
        if ($node === null) {
            return true;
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
                return false;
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
        return true;
    }

    public static function add($provider, $subject, $username)
    {
        Config::getInstance()->lock(true);
        try {
            /* again under the lock (lock() reloads the configuration): another login may have bound it meanwhile */
            if (!self::check($provider, $subject, $username)) {
                return false;
            }
            $mdl = new OIDCLogin();
            $node = $mdl->bindings->binding->Add();
            $node->provider = $provider;
            $node->subject = $subject;
            $node->username = $username;
            $node->created = gmdate('Y-m-d H:i:s') . ' UTC';
            $mdl->serializeToConfig(false, true);
            Config::getInstance()->save();
            return true;
        } finally {
            Config::getInstance()->unlock();
        }
    }
}
