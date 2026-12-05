<?php

/*
 * OIDC Login: settings page (System > Access > OIDC Login).
 */

namespace OPNsense\OIDCLogin;

class IndexController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        $this->view->setVar('lang', new L10nView($this->translator));
        $this->view->formDialogProvider = L10n::form($this->getForm('dialogProvider'));
        $this->view->formGridProvider = L10n::form($this->getFormGrid('dialogProvider')) + ['command_width' => '140'];
        $this->view->formGridBinding = L10n::form($this->getFormGrid('dialogBinding')) + ['command_width' => '60', 'hide_add' => true];
        $this->view->pick('OPNsense/OIDCLogin/index');
    }
}
