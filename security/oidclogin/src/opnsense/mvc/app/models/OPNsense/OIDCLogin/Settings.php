<?php

/*
 * OIDC Login: runtime view of the settings (raw config.xml values: the client secret is a write-only field of the
 * model, and the CA certificate is resolved), and the web GUI authentication server selection.
 */

namespace OPNsense\OIDCLogin;

use OPNsense\Core\Config;

class Settings
{
    /* prefix of the authentication server name of a provider (System > Settings > Administration) */
    public const ID_PREFIX = 'oidc-';

    private static function node()
    {
        $cfg = Config::getInstance()->object();
        return $cfg->OPNsense->oidclogin->providers ?? null;
    }

    private static function caPem($refid)
    {
        if ($refid === '') {
            return '';
        }
        foreach (Config::getInstance()->object()->ca ?? [] as $ca) {
            if ((string)$ca->refid === $refid) {
                return (string)base64_decode((string)$ca->crt);
            }
        }
        return '';
    }

    private static function groupNames($gids)
    {
        $names = [];
        $gids = array_filter(explode(',', (string)$gids), 'strlen');
        foreach (Config::getInstance()->object()->system->group ?? [] as $group) {
            if (in_array((string)$group->gid, $gids, true)) {
                $names[] = (string)$group->name;
            }
        }
        return $names;
    }

    /**
     * Groups, among the given names, that give every privilege (page-all).
     */
    public static function adminGroups(array $names)
    {
        $result = [];
        foreach (Config::getInstance()->object()->system->group ?? [] as $group) {
            $privs = explode(',', implode(',', (array)$group->priv));
            if (in_array((string)$group->name, $names, true) && in_array('page-all', $privs, true)) {
                $result[] = (string)$group->name;
            }
        }
        return $result;
    }

    private static function toArray($uuid, $node)
    {
        return [
            'uuid' => $uuid,
            'id' => self::ID_PREFIX . $uuid,
            'enabled' => (string)$node->enabled === '1',
            'name' => (string)$node->name,
            'issuer' => trim((string)$node->issuer),
            'client_id' => (string)$node->client_id,
            'client_secret' => (string)$node->client_secret,
            'scopes' => (string)$node->scopes,
            'prompt' => (string)$node->prompt,
            'id_token_alg' => (string)$node->id_token_alg,
            'ca_pem' => self::caPem((string)$node->ca),
            'allow_http' => (string)$node->allow_http === '1',
            'userinfo' => (string)$node->userinfo === '1',
            'username_claim' => (string)$node->username_claim,
            'username_transform' => (string)$node->username_transform,
            'email_domains' => array_values(array_filter(array_map('strtolower', explode(',', (string)$node->email_domains)), 'strlen')),
            'bind_subject' => (string)$node->bind_subject === '1',
            /* default (also for providers saved before this setting existed): administrator-added bindings */
            'existing_users' => (string)$node->existing_users === 'bind' ? 'bind' : 'bound_only',
            'trust_email' => (string)$node->trust_email === '1',
            'groups_claim' => (string)$node->groups_claim,
            'required_groups' => array_values(array_filter(explode(',', (string)$node->required_groups), 'strlen')),
            'create_users' => (string)$node->create_users === '1',
            'sync_groups' => self::groupNames($node->sync_groups),
            'default_groups' => self::groupNames($node->default_groups),
            'allow_root' => (string)$node->allow_root === '1',
        ];
    }

    /**
     * @return array uuid => provider settings
     */
    public static function providers()
    {
        $result = [];
        $node = self::node();
        if ($node !== null) {
            foreach ($node->provider as $provider) {
                $uuid = (string)$provider->attributes()['uuid'];
                if ($uuid !== '') {
                    $result[$uuid] = self::toArray($uuid, $provider);
                }
            }
        }
        return $result;
    }

    public static function provider($uuid)
    {
        return self::providers()[$uuid] ?? null;
    }

    /**
     * Authentication servers selected for the web GUI (System > Settings > Administration), "Local Database" when
     * none is selected (same default as the core).
     */
    public static function webguiServers()
    {
        $mode = (string)(Config::getInstance()->object()->system->webgui->authmode ?? '');
        return $mode !== '' ? explode(',', $mode) : ['Local Database'];
    }

    /* remove deleted providers from the web GUI authentication servers (System > Settings > Administration) */
    public static function removeWebguiServers(array $uuids)
    {
        $ids = array_map(fn($u) => self::ID_PREFIX . trim($u), $uuids);
        $cfg = Config::getInstance();
        $cfg->lock(true);
        try {
            $web = $cfg->object()->system->webgui ?? null;
            if ($web === null || (string)($web->authmode ?? '') === '') {
                return;
            }
            $servers = explode(',', (string)$web->authmode);
            $left = array_values(array_diff($servers, $ids));
            if (count($left) === count($servers)) {
                return;
            }
            $web->authmode = implode(',', $left !== [] ? $left : ['Local Database']);
            $cfg->save();
        } finally {
            $cfg->unlock();
        }
    }

    public static function allowedForWebgui(array $provider)
    {
        return $provider['enabled'] && in_array($provider['id'], self::webguiServers(), true);
    }

    /**
     * True when the provider is selected for the web GUI and no other selected server would remain usable
     * (Local Database, a configured server, or another enabled provider).
     */
    public static function isLastWebguiServer($uuids)
    {
        /* one uuid or a batch (comma separated, as the grid sends it): is a login method left after all of them? */
        $ids = array_map(fn($u) => self::ID_PREFIX . trim($u), explode(',', (string)$uuids));
        $servers = self::webguiServers();
        if (empty(array_intersect($ids, $servers))) {
            return false;
        }
        $providers = self::providers();
        $known = array_keys((new \OPNsense\Auth\AuthenticationFactory())->listServers());
        foreach ($servers as $server) {
            if (in_array($server, $ids, true)) {
                continue;
            }
            if (in_array($server, $known, true)) {
                return false;
            }
            if (strpos($server, self::ID_PREFIX) === 0) {
                $other = $providers[substr($server, strlen(self::ID_PREFIX))] ?? null;
                if ($other !== null && $other['enabled']) {
                    return false;
                }
            }
        }
        return true;
    }

    /**
     * Callback URL for the host the browser uses, when that host is acceptable: an IP address, or a name of this
     * firewall (host name, host.domain, alternate host names of System > Settings > Administration), or any name
     * when the DNS rebind check is disabled there. Same rule as the core login page.
     * @return string|null
     */
    public static function redirectUri($httpHost)
    {
        $httpHost = (string)$httpHost;
        if (!preg_match('/^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(:[0-9]{1,5})?$/', $httpHost, $m)) {
            return null;
        }
        $host = trim($m[1], '[]');
        $web = Config::getInstance()->object()->system->webgui;
        $sys = Config::getInstance()->object()->system;
        $ok = filter_var($host, FILTER_VALIDATE_IP) !== false || isset($web->nodnsrebindcheck);
        if (!$ok) {
            $names = [(string)$sys->hostname . '.' . (string)$sys->domain, (string)$sys->hostname, 'localhost'];
            $names = array_merge($names, preg_split('/\s+/', trim((string)$web->althostnames)));
            $ok = in_array(strtolower($host), array_map('strtolower', array_filter($names, 'strlen')), true);
        }
        if (!$ok) {
            return null;
        }
        $proto = (string)$web->protocol === 'http' ? 'http' : 'https';
        return "{$proto}://{$httpHost}/oidc_login.php";
    }
}
