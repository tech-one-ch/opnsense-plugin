<?php

/*
 * Proxy Policies: own translations. OPNsense only ships translations for its official plugins, so this plugin
 * carries its French strings here. Rule: French when the user's (or the system) GUI language is French,
 * English for every other language. Strings are keyed by their English text.
 */

namespace OPNsense\ProxyPolicies;

use OPNsense\Core\Config;

class L10n
{
    private static $french = null;

    /**
     * True when the current GUI language (user setting, else system setting) is French.
     */
    public static function isFrench()
    {
        if (self::$french === null) {
            $lang = '';
            try {
                $cfg = Config::getInstance()->object();
                $lang = (string)($cfg->system->language ?? '');
                $user = $_SESSION['Username'] ?? '';
                if ($user !== '') {
                    foreach ($cfg->system->user as $node) {
                        if ((string)$node->name == $user && !empty((string)$node->language)) {
                            $lang = (string)$node->language;
                            break;
                        }
                    }
                }
            } catch (\Throwable $e) {
                $lang = '';
            }
            self::$french = stripos($lang, 'fr') === 0;
        }
        return self::$french;
    }

    /**
     * Force the language (command line scripts run for a GUI user: the request says which language to answer in).
     */
    public static function setFrench($french)
    {
        self::$french = (bool)$french;
    }

    /**
     * Translate one English string (unknown strings are returned unchanged).
     */
    public static function t($text)
    {
        if (!self::isFrench() || !is_string($text) || $text === '') {
            return $text;
        }
        $dict = L10nFr::strings();
        return $dict[$text] ?? $text;
    }

    /**
     * Translate a parsed form (getForm) or grid (getFormGrid) structure in place: label, help, hint, tab_descr.
     */
    public static function form($data)
    {
        if (!self::isFrench() || !is_array($data)) {
            return $data;
        }
        foreach ($data as $key => $value) {
            if (is_array($value)) {
                $data[$key] = self::form($value);
            } elseif (in_array($key, ['label', 'help', 'hint', 'tab_descr'], true) && is_string($value)) {
                $data[$key] = self::t($value);
            }
        }
        return $data;
    }

    /**
     * Translate API data: option lists ({value, selected}), "%field" display values, validation messages.
     */
    public static function api($data)
    {
        if (!self::isFrench() || !is_array($data)) {
            return $data;
        }
        foreach ($data as $key => $value) {
            if (is_array($value)) {
                $data[$key] = self::api($value);
            } elseif (is_string($value) && (
                ($key === 'value' && isset($data['selected']))
                || (is_string($key) && $key !== '' && $key[0] === '%')
            )) {
                $data[$key] = self::t($value);
            }
        }
        if (isset($data['validations']) && is_array($data['validations'])) {
            foreach ($data['validations'] as $field => $msg) {
                $data['validations'][$field] = is_array($msg) ? array_map([self::class, 't'], $msg) : self::t($msg);
            }
        }
        return $data;
    }
}
