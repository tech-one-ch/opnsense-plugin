#!/usr/bin/env node
/*
 * OIDC Login: browser test (Playwright) of a real login through an identity provider. Dev tool, not installed.
 *
 * Environment:
 *   GUI_URL        firewall GUI, e.g. https://192.0.2.1
 *   PROVIDER       provider name (text of the login page link)
 *   IDP            keycloak | authentik (login form of the provider)
 *   OUT            folder for the screenshots (default: ./e2e-out)
 * Usage:
 *   node e2e.js login <user> <password> <ok|denied>   login, expect the dashboard or the refusal page
 *   node e2e.js settings <user> <password>             login, then check the settings page (grid, status, test, dialog)
 *   node e2e.js password <user> <password> <ok|denied> classic password login form (to check the "SSO only" mode)
 * Exit code 0 when the expectation is met. Needs: npm i -g playwright (NODE_PATH=$(npm root -g)).
 */
'use strict';
const {chromium} = require('playwright');
const fs = require('fs');

const GUI = (process.env.GUI_URL || '').replace(/\/$/, '');
const PROVIDER = process.env.PROVIDER || '';
const IDP = process.env.IDP || 'keycloak';
const OUT = process.env.OUT || './e2e-out';
const [mode, user, password, expect] = process.argv.slice(2);

function fail(msg) {
    console.error('FAIL: ' + msg);
    process.exit(1);
}

async function idpLogin(page) {
    if (IDP === 'keycloak') {
        await page.waitForSelector('#username', {timeout: 15000});
        await page.fill('#username', user);
        await page.fill('#password', password);
        await page.click('#kc-login');
    } else if (IDP === 'authentik') {
        /* authentik flow executor (shadow DOM, pierced by Playwright CSS selectors) */
        await page.waitForSelector('input[name="uidField"]', {timeout: 20000});
        await page.fill('input[name="uidField"]', user);
        /* two steps: user name, then password (a hidden password field exists for password managers) */
        await page.click('button[type="submit"]');
        await page.waitForSelector('ak-stage-password input[name="password"]', {state: 'visible', timeout: 15000});
        await page.fill('ak-stage-password input[name="password"]', password);
        await page.click('ak-stage-password button[type="submit"]');
    } else {
        fail('unknown IDP ' + IDP);
    }
}

async function ssoLogin(page) {
    await page.goto(GUI + '/', {waitUntil: 'domcontentloaded'});
    const link = page.locator('.login-sso-link-container a', {hasText: PROVIDER});
    if (await link.count() === 0) {
        await page.screenshot({path: OUT + '/no-link.png'});
        fail(`no "${PROVIDER}" link on the login page`);
    }
    await link.first().click();
    await idpLogin(page);
    await page.waitForLoadState('domcontentloaded');
    await page.waitForURL(u => u.toString().startsWith(GUI), {timeout: 20000}).catch(() => {});
}

(async () => {
    if (!GUI || !mode || !user) {
        fail('usage: see the header of this file');
    }
    fs.mkdirSync(OUT, {recursive: true});
    const browser = await chromium.launch();
    const ctx = await browser.newContext({ignoreHTTPSErrors: true, viewport: {width: 1280, height: 900}});
    const page = await ctx.newPage();
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    try {
        if (mode === 'password') {
            await page.goto(GUI + '/', {waitUntil: 'domcontentloaded'});
            await page.fill('#usernamefld', user);
            await page.fill('#passwordfld', password);
            await page.click('button[name="login"]');
            await page.waitForLoadState('domcontentloaded');
            const logged = await page.locator('#usernamefld').count() === 0;
            await page.screenshot({path: `${OUT}/password-${user}.png`});
            if ((expect === 'ok') !== logged) {
                fail(`password login of ${user}: expected ${expect}, got ${logged ? 'ok' : 'denied'}`);
            }
            console.log(`password login ${user}: ${expect} as expected`);
        } else if (mode === 'login') {
            await ssoLogin(page);
            const url = page.url();
            const body = await page.locator('body').innerText().catch(() => '');
            await page.screenshot({path: `${OUT}/login-${user}.png`});
            const onGui = url.startsWith(GUI + '/');
            const refused = url.startsWith(GUI + '/oidc_login.php');
            const ok = onGui && !refused && await page.locator('#usernamefld').count() === 0 && body.includes(user);
            if (expect === 'ok' && !ok) {
                fail(`login of ${user} failed: ${url} ${body.slice(0, 300)}`);
            }
            if (expect === 'denied' && !refused) {
                fail(`login of ${user} was not refused: ${url}`);
            }
            console.log(`login ${user}: ${expect} as expected` + (expect === 'denied' ? ` (${body.split('\n').filter(Boolean)[1] || ''})` : ''));
        } else if (mode === 'settings') {
            await ssoLogin(page);
            await page.goto(GUI + '/ui/oidclogin/', {waitUntil: 'networkidle'});
            const row = page.locator('.tabulator-row', {hasText: PROVIDER});
            await row.first().waitFor({timeout: 15000});
            const status = await page.locator('#oidcStatus').innerText();
            if (!status.includes('oidc_login.php')) {
                fail('status without callback URL: ' + status);
            }
            await page.screenshot({path: `${OUT}/settings.png`, fullPage: true});
            /* test button */
            await row.first().locator('.oidc-test').click();
            const dlg = page.locator('.modal-dialog', {hasText: 'oidc_login.php'});
            await dlg.waitFor({timeout: 20000});
            const dlgText = await dlg.innerText();
            await page.screenshot({path: `${OUT}/settings-test.png`});
            if (!/answers|répond/.test(dlgText)) {
                fail('provider test failed: ' + dlgText);
            }
            await dlg.locator('button', {hasText: /Close|Fermer/}).click();
            await page.locator('.bootstrap-dialog').waitFor({state: 'detached', timeout: 10000}).catch(() => {});
            await page.waitForTimeout(500);
            /* edit dialog: the secret is never sent back */
            await row.first().locator('.command-edit').click();
            const secret = page.locator('[id="provider.client_secret"]');
            await secret.waitFor({timeout: 10000});
            await page.waitForTimeout(500);
            if ((await secret.inputValue()) !== '') {
                fail('the client secret is shown in the edit dialog');
            }
            await page.screenshot({path: `${OUT}/settings-dialog.png`});
            console.log('settings page: grid, status, test and dialog OK');
        } else {
            fail('unknown mode ' + mode);
        }
        if (errors.length) {
            fail('JavaScript errors: ' + errors.join(' | '));
        }
    } finally {
        await browser.close();
    }
})().catch(e => fail(e.stack || String(e)));
