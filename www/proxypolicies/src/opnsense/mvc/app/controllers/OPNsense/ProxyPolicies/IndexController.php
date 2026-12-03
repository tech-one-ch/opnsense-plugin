<?php

namespace OPNsense\ProxyPolicies;

/**
 * Proxy Policies GUI: one page per menu entry (Proxy menu). Each page only gets the forms it uses.
 */
class IndexController extends \OPNsense\Base\IndexController
{
    /**
     * Common part of every page: translator (plugin strings in French when the GUI language is French, else
     * English), the given settings forms (form name => view variable) and CRUD dialogs + grids (dialog names).
     */
    private function page($view, array $forms = [], array $dialogs = [])
    {
        $this->view->setVar('lang', new L10nView($this->translator));
        foreach ($forms as $form => $var) {
            $this->view->$var = L10n::form($this->getForm($form));
        }
        foreach ($dialogs as $name) {
            $this->view->{"formDialog{$name}"} = L10n::form($this->getForm("dialog{$name}"));
            $this->view->{"formGrid{$name}"} = L10n::form($this->getFormGrid("dialog{$name}"));
        }
        $this->view->pick('OPNsense/ProxyPolicies/' . $view);
    }

    /* Dashboard */
    public function indexAction()
    {
        $this->page('index');
    }

    public function networksAction()
    {
        $this->page('networks', [], ['Network']);
    }

    /* rules, exceptions and the policy tester */
    public function rulesAction()
    {
        $this->page('rules', [], ['Rule', 'Bypass']);
    }

    /* client groups, domain lists, schedules, shared explicit proxy addresses */
    public function objectsAction()
    {
        $this->page('objects', [], ['Client', 'DomainList', 'Schedule', 'Address']);
    }

    public function temporaryAction()
    {
        $this->page('temporary');
    }

    public function logAction()
    {
        $this->page('log');
    }

    public function reportsAction()
    {
        $this->page('reports');
    }

    public function settingsAction()
    {
        $this->page('settings', ['general' => 'generalForm', 'blockpage' => 'blockForm', 'ad' => 'adForm']);
    }

    public function wizardAction()
    {
        $this->page('wizard');
    }
}
