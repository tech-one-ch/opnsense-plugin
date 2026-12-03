<?php

namespace OPNsense\ProxyPolicies;

use OPNsense\Core\Config;

/**
 * The os-squid settings this plugin needs, driven from the plugin: computed from the plugin settings, compared with
 * the os-squid configuration and written on Apply (the os-squid pages are then only needed for advanced settings).
 * Nothing is touched while the plugin is disabled.
 */
class OsSquid
{
    /**
     * Wanted os-squid values: field path (relative to //OPNsense/proxy) => [value, English label].
     * Only the fields the plugin must control are listed.
     */
    public static function desired(ProxyPolicies $mdl = null)
    {
        $mdl = $mdl ?? new ProxyPolicies();
        if ((string)$mdl->general->enabled != '1' || !class_exists('\OPNsense\Proxy\Proxy')) {
            return [];
        }
        $has_net = false;
        $has_int = false;
        $exp_ifs = [];
        foreach ($mdl->networks->network->iterateItems() as $net) {
            if ((string)$net->enabled != '1') {
                continue;
            }
            $has_net = true;
            if (in_array((string)$net->mode, ['transparent', 'both'])) {
                $has_int = true;
            }
            if (in_array((string)$net->mode, ['explicit', 'both'])) {
                $exp_ifs[] = (string)$net->interface;
            }
        }
        if (!$has_net) {
            return [];
        }
        $fwd = Config::getInstance()->object()->OPNsense->proxy->forward ?? null;
        $want = [
            'general.enabled' => ['1', 'Squid enabled'],
        ];
        if ($has_int) {
            $want['forward.transparentMode'] = ['1', 'Transparent HTTP proxy'];
            // the plugin runs the HTTPS intercept itself (per network, SNI only): os-squid's must stay off
            $want['forward.sslbump'] = ['0', 'SSL inspection (os-squid)'];
            $want['forward.sslnobumpsites'] = ['', 'SSL no bump sites'];
        }
        $ca = trim((string)$mdl->general->ca);
        if ($ca !== '') {
            $want['forward.sslcertificate'] = [$ca, 'CA used for the transparent HTTPS intercept'];
        }
        // the networks managed here must not also be os-squid "Proxy interfaces" (two listeners, os-squid rules)
        $ifs = $fwd !== null ? array_filter(explode(',', (string)$fwd->interfaces)) : [];
        $keep = array_values(array_diff($ifs, $exp_ifs));
        if (count($keep) != count($ifs)) {
            $want['forward.interfaces'] = [implode(',', $keep), 'Proxy interfaces (os-squid Forward Proxy)'];
        }
        return $want;
    }

    private static function current($path)
    {
        $node = Config::getInstance()->object()->OPNsense->proxy ?? null;
        foreach (explode('.', $path) as $step) {
            if ($node === null || !isset($node->$step)) {
                return '';
            }
            $node = $node->$step;
        }
        return (string)$node;
    }

    /**
     * Comparison for the GUI. @return array rows [field, label, current, wanted, ok]
     */
    public static function diff(ProxyPolicies $mdl = null)
    {
        $rows = [];
        foreach (self::desired($mdl) as $path => list($value, $label)) {
            $cur = self::current($path);
            $rows[] = ['field' => $path, 'label' => L10n::t($label), 'current' => $cur, 'wanted' => $value, 'ok' => $cur === $value];
        }
        return $rows;
    }

    /**
     * Current values of the fields the plugin controls (to restore them when the generated configuration is refused).
     */
    public static function snapshot(ProxyPolicies $mdl = null)
    {
        $out = [];
        foreach (array_keys(self::desired($mdl)) as $path) {
            $out[$path] = self::current($path);
        }
        return $out;
    }

    /**
     * Write values (path => value) to the os-squid model. @return array [changed(bool), errors(string[])]
     */
    public static function write(array $values)
    {
        if (empty($values) || !class_exists('\OPNsense\Proxy\Proxy')) {
            return [false, []];
        }
        $proxy = new \OPNsense\Proxy\Proxy();
        $changed = false;
        foreach ($values as $path => $value) {
            $node = $proxy;
            foreach (explode('.', $path) as $step) {
                $node = $node->$step;
            }
            if ((string)$node !== (string)$value) {
                $node->setValue((string)$value);
                $changed = true;
            }
        }
        if (!$changed) {
            return [false, []];
        }
        $errors = [];
        foreach ($proxy->performValidation() as $msg) {
            $errors[] = $msg->getField() . ': ' . $msg->getMessage();
        }
        if (!empty($errors)) {
            return [false, $errors];
        }
        $proxy->serializeToConfig();
        Config::getInstance()->save();
        return [true, []];
    }

    /**
     * Push the wanted values. @return array [changed, errors, previous values]
     */
    public static function enforce(ProxyPolicies $mdl = null)
    {
        $want = [];
        foreach (self::desired($mdl) as $path => list($value, $label)) {
            $want[$path] = $value;
        }
        $before = self::snapshot($mdl);
        list($changed, $errors) = self::write($want);
        return [$changed, $errors, $before];
    }

    /**
     * Certificate authorities of System > Trust: refid => description.
     */
    public static function authorities()
    {
        $out = [];
        foreach (Config::getInstance()->object()->ca ?? [] as $ca) {
            $out[(string)$ca->refid] = (string)$ca->descr;
        }
        return $out;
    }

    /**
     * Create an internal CA for the transparent HTTPS intercept (only used to read the SNI, never installed on clients).
     * @return array [refid|null, error]
     */
    public static function createAuthority()
    {
        if (!class_exists('\OPNsense\Trust\Ca')) {
            return [null, 'System > Trust is not available'];
        }
        $name = 'Proxy Policies CA';
        foreach (self::authorities() as $ref => $descr) {
            if ($descr === $name) {
                return [$ref, ''];
            }
        }
        $mdl = new \OPNsense\Trust\Ca();
        $node = $mdl->ca->Add();
        $node->setNodes([
            'action' => 'internal', 'descr' => $name, 'key_type' => '2048', 'digest' => 'sha256', 'lifetime' => '3650',
            'country' => 'CH', 'commonname' => 'proxy-policies-ca', 'organization' => 'Proxy Policies',
        ]);
        // same steps as the System > Trust controller (Api\CaController::setBaseHook) for an internal CA
        $node->refid = uniqid();
        $data = \OPNsense\Trust\Store::createCert('2048', '3650', $node->dn(), 'sha256', null, 'v3_ca', []);
        if (empty($data['crt']) || empty($data['prv'])) {
            return [null, $data['error'] ?? 'certificate generation failed'];
        }
        $node->crt = base64_encode($data['crt']);
        $node->prv = base64_encode($data['prv']);
        $errors = [];
        foreach ($mdl->performValidation() as $msg) {
            $errors[] = $msg->getField() . ': ' . $msg->getMessage();
        }
        if (!empty($errors)) {
            return [null, implode("\n", $errors)];
        }
        $ref = (string)$node->refid;
        $mdl->serializeToConfig();
        Config::getInstance()->save();
        (new \OPNsense\Core\Backend())->configdRun('system trust configure', true);
        return [$ref, ''];
    }

    /** menu of the package (English, never modified: the package files must keep their checksums) */
    const MENU = '/usr/local/opnsense/mvc/app/models/OPNsense/ProxyPolicies/Menu/Menu.xml';
    /** generated menu overlay, not part of the package (merged after MENU: French labels, hidden Squid menu) */
    const MENU_OVERLAY = '/usr/local/opnsense/mvc/app/models/OPNsense/ProxyPoliciesMenu/Menu/Menu.xml';

    /** menu labels: English (Menu.xml) => French (overlay, when the GUI language is French) */
    const MENU_FR = [
        'Dashboard' => 'Tableau de bord', 'Networks' => 'Réseaux', 'Rules' => 'Règles', 'Objects' => 'Objets',
        'Temporary access' => 'Accès temporaire', 'Log' => 'Journal', 'Reports' => 'Rapports', 'Settings' => 'Réglages',
        'Setup wizard' => 'Assistant de mise en place',
    ];

    /**
     * Write the menu overlay: French labels of the Proxy menu, and the original "Services > Squid Web Proxy" menu
     * hidden unless $show (its pages stay reachable by URL). The menu is shared by all users: its labels follow the
     * language of the user who applies (GUI session); an API call without session keeps the current labels unless
     * the system language is set. @return bool changed
     */
    public static function menu($show)
    {
        $old = is_readable(self::MENU_OVERLAY) ? file_get_contents(self::MENU_OVERLAY) : '';
        $syslang = (string)(Config::getInstance()->object()->system->language ?? '');
        $french = (!empty($_SESSION['Username'] ?? '') || $syslang !== '') ? L10n::isFrench()
            : strpos($old, 'VisibleName="' . self::MENU_FR['Dashboard'] . '"') !== false;
        $items = '';
        $src = is_readable(self::MENU) ? @simplexml_load_file(self::MENU) : false;
        if ($french && $src !== false && isset($src->Proxy)) {
            foreach ($src->Proxy->children() as $id => $node) {
                $label = (string)$node['VisibleName'];
                if (isset(self::MENU_FR[$label])) {
                    $items .= sprintf("        <%s VisibleName=\"%s\" url=\"%s\"/>\n", $id,
                        htmlspecialchars(self::MENU_FR[$label], ENT_QUOTES), htmlspecialchars((string)$node['url'], ENT_QUOTES));
                }
            }
        }
        $new = "<menu>\n    <!-- generated by Proxy Policies (Apply): do not edit -->\n"
            . ($items !== '' ? "    <Proxy VisibleName=\"Proxy\">\n{$items}    </Proxy>\n" : '')
            . ($show ? '' : "    <Services><SquidWebProxy visibility=\"delete\"/></Services>\n")
            . "</menu>\n";
        if ($new === $old) {
            return false;
        }
        @mkdir(dirname(self::MENU_OVERLAY), 0755, true);
        file_put_contents(self::MENU_OVERLAY . '.new', $new);
        chmod(self::MENU_OVERLAY . '.new', 0644);
        rename(self::MENU_OVERLAY . '.new', self::MENU_OVERLAY);
        @unlink('/var/lib/php/tmp/opnsense_menu_cache.xml');
        return true;
    }
}
