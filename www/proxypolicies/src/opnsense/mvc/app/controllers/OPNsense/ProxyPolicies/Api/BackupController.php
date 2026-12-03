<?php

namespace OPNsense\ProxyPolicies\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Config;
use OPNsense\ProxyPolicies\L10n;
use OPNsense\ProxyPolicies\ProxyPolicies;

/**
 * Export / import of the plugin settings (config.xml //OPNsense/proxypolicies) as JSON. The Active Directory keytab is not
 * part of the model: it is never exported, and an import never touches it (upload it again on another firewall).
 */
class BackupController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'proxypolicies';
    protected static $internalModelClass = '\OPNsense\ProxyPolicies\ProxyPolicies';

    const MAX_IMPORT = 8388608;
    const UUID_RE = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i';

    /**
     * Raw values of a model node: containers -> arrays (array items keyed by uuid), fields -> stored string value.
     */
    private static function rawNodes($node)
    {
        $out = [];
        foreach ($node->iterateItems() as $key => $child) {
            if ($child->isContainer()) {
                $out[$key] = self::rawNodes($child);
            } else {
                $out[$key] = (string)$child;
            }
        }
        return $out;
    }

    /**
     * Replace the content of a container node with imported data. Array nodes: every item replaced, uuids kept
     * (the rules reference lists, networks... by uuid). Plain fields missing in the import get their default.
     * @return int|null number of items for an array node
     */
    private static function replaceNode($node, $data, $path, array &$errors, array &$counts)
    {
        if (!is_array($data)) {
            $data = [];
        }
        if ($node->isArrayType()) {
            foreach (array_keys(iterator_to_array($node->iterateItems())) as $uuid) {
                $node->del($uuid);
            }
            $n = 0;
            foreach ($data as $uuid => $item) {
                if (!preg_match(self::UUID_RE, (string)$uuid) || !is_array($item)) {
                    $errors[] = sprintf(L10n::t('%s: invalid entry "%s".'), $path, htmlspecialchars(substr((string)$uuid, 0, 40)));
                    continue;
                }
                $child = $node->add(strtolower((string)$uuid));
                self::replaceNode($child, $item, $path, $errors, $counts);
                $n++;
            }
            // "networks.network" -> "networks"
            $counts[explode('.', $path)[0]] = $n;
            return $n;
        }
        foreach ($node->iterateItems() as $key => $child) {
            $sub = $path === '' ? $key : "{$path}.{$key}";
            if ($child->isContainer()) {
                self::replaceNode($child, $data[$key] ?? [], $sub, $errors, $counts);
            } elseif (array_key_exists($key, $data)) {
                if (!is_scalar($data[$key]) && $data[$key] !== null) {
                    $errors[] = sprintf(L10n::t('%s: a text value is expected.'), $sub);
                    continue;
                }
                $child->setValue((string)$data[$key]);
            } else {
                $child->applyDefault();
            }
        }
        return null;
    }

    /**
     * GET backup/export: file proxypolicies-<date>.json = {plugin, version, exported, config}.
     */
    public function exportAction()
    {
        $mdl = new ProxyPolicies();
        $payload = [
            'plugin' => 'proxypolicies',
            'version' => (string)$mdl->getVersion(),
            'exported' => date('c'),
            'config' => self::rawNodes($mdl),
        ];
        $name = 'proxypolicies-' . date('Y-m-d') . '.json';
        $this->response->setContentType('application/json', 'UTF-8');
        $this->response->setRawHeader('Content-Disposition: attachment; filename=' . $name);
        $this->response->setContent(json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE));
    }

    /**
     * POST backup/import: data (the exported JSON text), mode = replace. Everything is validated before anything is
     * saved; config.xml is backed up first to /conf/backup/manual/. Takes effect on Apply.
     */
    public function importAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'message' => L10n::t('Use POST.')];
        }
        if ((string)($this->request->getPost('mode') ?: 'replace') !== 'replace') {
            return ['status' => 'failed', 'message' => L10n::t('Only the "replace" import mode is supported.')];
        }
        $text = (string)$this->request->getPost('data');
        if ($text === '' || strlen($text) > self::MAX_IMPORT) {
            return ['status' => 'failed', 'message' => L10n::t('Choose an export file of Proxy Policies (JSON, 8 MB maximum).')];
        }
        $data = json_decode($text, true);
        if (!is_array($data) || ($data['plugin'] ?? '') !== 'proxypolicies' || !isset($data['config']) || !is_array($data['config'])) {
            return ['status' => 'failed', 'message' => L10n::t('This file is not an export of Proxy Policies.')];
        }
        $mdl = $this->getModel();
        $current = (string)$mdl->getVersion();
        $version = (string)($data['version'] ?? '');
        if (!preg_match('/^[0-9]+(\.[0-9]+)*$/', $version) || (int)explode('.', $version)[0] > (int)explode('.', $current)[0]) {
            return ['status' => 'failed', 'message' => sprintf(
                L10n::t('This export comes from version %s, newer than the installed plugin (%s): update the plugin first.'),
                htmlspecialchars(substr($version, 0, 20)), $current)];
        }
        $errors = [];
        $counts = [];
        try {
            foreach ($mdl->iterateItems() as $key => $child) {
                if ($child->isContainer()) {
                    self::replaceNode($child, $data['config'][$key] ?? [], $key, $errors, $counts);
                }
            }
        } catch (\Throwable $e) {
            $errors[] = L10n::t('The file content does not match the settings structure.');
        }
        if (empty($errors)) {
            // relations (rule -> list...) are checked against the imported items, not the cached old ones
            ProxyPolicies::resetRelationCache();
            foreach ($mdl->performValidation(true) as $msg) {
                $errors[] = $msg->getField() . ': ' . L10n::t($msg->getMessage());
            }
        }
        if (!empty($errors)) {
            return ['status' => 'failed', 'counts' => $counts, 'message' => L10n::t('Import refused, nothing was changed:')
                . "\n" . implode("\n", array_slice(array_unique($errors), 0, 30))];
        }
        // safety copy of the whole configuration before the change (manual folder, see bugs-known #7)
        $dir = '/conf/backup/manual';
        @mkdir($dir, 0700, true);
        $copy = $dir . '/config-before-proxypolicies-import-' . date('YmdHis') . '.xml';
        if (!@copy('/conf/config.xml', $copy)) {
            return ['status' => 'failed', 'message' => L10n::t('Could not back up config.xml: import cancelled, nothing was changed.')];
        }
        @chmod($copy, 0600);
        $this->save(false, true);
        $summary = [];
        foreach ($counts as $path => $n) {
            $summary[] = "{$path}: {$n}";
        }
        return ['status' => 'ok', 'counts' => $counts, 'backup' => $copy, 'message' => sprintf(
            L10n::t('Settings imported (%s). Previous configuration saved to %s. Click Apply to activate them.'),
            implode(', ', $summary), $copy)];
    }
}
