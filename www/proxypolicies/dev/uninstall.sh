#!/bin/sh
# Remove the Proxy Policies (proxypolicies) plugin files from an OPNsense box over SSH.
# The settings stay in config.xml (//OPNsense/proxypolicies) unless removed by hand.
# PAC entries and firewall aliases named "proxypolicies ..." stay: delete them in the GUI if needed.
# The Active Directory keytab (a secret) is deleted: upload it again after a reinstall.
# The WPAD web server is stopped; its DHCP option 252 entries (Dnsmasq, "proxypolicies ...") stay: delete them in the GUI.
# Usage: SSH_CMD="ssh root@firewall" ./uninstall.sh
set -eu
SSH_CMD="${SSH_CMD:?set SSH_CMD to the ssh command of the firewall, e.g. SSH_CMD=\"ssh root@firewall\"}"

$SSH_CMD '/usr/local/opnsense/scripts/proxypolicies/wpad.sh stop >/dev/null 2>&1; rm -rf /usr/local/opnsense/mvc/app/controllers/OPNsense/ProxyPolicies \
  /usr/local/opnsense/mvc/app/models/OPNsense/ProxyPolicies \
  /usr/local/opnsense/mvc/app/views/OPNsense/ProxyPolicies \
  /usr/local/opnsense/service/templates/OPNsense/ProxyPolicies \
  /usr/local/opnsense/scripts/proxypolicies \
  /usr/local/opnsense/service/conf/actions.d/actions_proxypolicies.conf \
  /usr/local/opnsense/service/conf/actions.d/actions_proxypolicieswpad.conf \
  /usr/local/etc/inc/plugins.inc.d/proxypolicies.inc /usr/local/etc/newsyslog.conf.d/proxypolicies \
  /usr/local/etc/squid/pre-auth/60-proxypolicies.conf \
  /usr/local/opnsense/www/js/proxypolicies /usr/local/opnsense/mvc/app/models/OPNsense/ProxyPoliciesMenu \
  /usr/local/etc/squid/proxypolicies /usr/local/etc/squid/proxypolicies-remote /var/proxypolicies && \
  rm -f /usr/local/share/squid-langpack/*/ERR_PROXYPOLICIES_BLOCKED /usr/local/etc/squid/errors/*/ERR_PROXYPOLICIES_BLOCKED && \
  rm -f /usr/local/etc/squid/proxypolicies.keytab /usr/local/etc/squid/proxypolicies.keytab.new && \
  rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json \
        /var/lib/php/tmp/mdl_cache_OPNsense_ProxyPolicies_ProxyPolicies.json && \
  service configd restart >/dev/null && (nohup /usr/local/sbin/configctl cron restart >/dev/null 2>&1 &) && \
  /usr/local/sbin/configctl template reload OPNsense/Proxy && \
  /usr/local/sbin/configctl proxy reload && /usr/local/sbin/configctl filter reload && echo "proxypolicies removed"'
