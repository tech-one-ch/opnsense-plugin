<?php

namespace OPNsense\ProxyPolicies;

/**
 * Wrapper around the OPNsense view translator: plugin strings first, then the normal OPNsense translation.
 */
class L10nView
{
    private $inner;

    public function __construct($inner)
    {
        $this->inner = $inner;
    }

    public function _($text, $placeholders = [])
    {
        $translated = L10n::t($text);
        if ($translated !== $text) {
            foreach ($placeholders as $k => $v) {
                $translated = str_replace('%' . $k . '%', $v, $translated);
            }
            return $translated;
        }
        return $this->inner !== null ? $this->inner->_($text, $placeholders) : $text;
    }

    public function __call($name, $args)
    {
        return call_user_func_array([$this->inner, $name], $args);
    }
}
