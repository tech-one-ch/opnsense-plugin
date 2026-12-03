# Journal des versions

[English version](CHANGELOG.md)

## Proxy Policies (`os-proxypolicies`)

### Non publié
- Traduction ajoutée pour le message du testeur sur les clients donnés par adresse MAC.
- Paquets indépendants de la version (`PLUGIN_NO_ABI`) : un seul paquet pour toutes les versions d'OPNsense.
- Dépôt de paquets signé sur GitHub Pages, paquet d'amorçage `os-techone-repo`, vérifications CI et construction sous Linux.

### 0.4.1 (2026-11-27)
- Sécurité : les adresses du pare-feu lui-même refusées via le proxy comprennent maintenant les adresses réelles des
  interfaces (IPv4 en DHCP / PPPoE, toutes les adresses IPv6), dans un fichier mis à jour à chaque changement
  d'adresse (hook newwanip).
- Sécurité : le droit « politique » n'accède plus aux réglages généraux, de page de blocage et Active Directory
  (`settings/get`, `settings/set`) : seulement aux endpoints par élément (réseaux, règles, objets…).

### 0.4.0 (2026-11-27)
Première version publiée dans ce dépôt. Les versions sont renumérotées : les versions internes précédentes
(numérotées de 1.x à 4.0) n'ont jamais été publiées.
- Paquet `os-proxypolicies` construit avec l'outillage officiel des plugins ; dépend d'os-squid. La suppression du
  paquet efface tout ce que le plugin a généré (config Squid, règles du pare-feu, option DHCP WPAD, entrées PAC, alias,
  données, keytab) ; les réglages restent dans config.xml.
- Aucun fichier du paquet n'est modifié pendant le fonctionnement : les libellés français du menu et le masquage du
  menu os-squid vont dans une surcouche de menu générée.
- Catalogue : listes intégrées « Windows essentiels » (test de connexion, vérification des certificats, SmartScreen,
  ajoutée comme exception pour tous les réseaux), « Windows Update et Microsoft Edge », « Connexion Microsoft 365 ».
- Testeur : en transparent, un nom qui a la même adresse qu'un hôte d'une exception « Direct » est signalé direct.
- Fonctions principales (des versions internes) : mode du proxy par réseau (transparent, explicite, les deux) et
  action par défaut, une seule liste de règles ordonnée, groupes de clients, listes de domaines et catégories
  téléchargeables, horaires, exceptions (via le proxy ou directes), options anti-contournement, authentification unique
  Active Directory (Kerberos) avec règles par groupe, adresse partagée du proxy explicite, WPAD (option DHCP 252 et un
  petit serveur web), accès temporaire, journal en direct et connexions ouvertes, rapports, testeur de politique,
  export / import, assistant de mise en place, traduction française ; le plugin pilote les réglages os-squid dont il a
  besoin et l'Apply est transactionnel (Squid vérifie la configuration avant tout changement).
