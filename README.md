# Sécurisation Debian 12 (Bookworm) / 13 (Trixie)

Script et configurations pour renforcer la sécurité d'un serveur Debian 12 ou 13, couvrant : durcissement SSH, firewall iptables/ufw, fail2ban, PSAD, Lynis, rkhunter, Apache + PHP.

> **Niveau de test, en toute franchise :** la syntaxe est vérifiée (`bash -n`, `sshd -t`, `apache2 -t`,
> `fail2ban-client -t`, `fail2ban-regex` sur des lignes de log d'exemple), mais le script **n'a pas été exécuté de bout en bout**
> sur Debian 12 ni sur Debian 13. Ne le lancez pas en production sans accès console de secours (KVM, console du fournisseur).
> Voir « Limites connues et versions » plus bas.

---

## Stack / Outils couverts

- **SSH** — durcissement de sshd_config (algorithmes modernes, désactivation des options obsolètes)
- **UFW / iptables** — firewall applicatif + règles de protection contre les scans et flood
- **fail2ban** — bannissement automatique des IPs malveillantes (SSH, Apache, phpMyAdmin, MySQL…)
- **PSAD** — détection de scans de ports via les logs iptables
- **Lynis** — audit de sécurité du système (paquet Debian, rapport local dans `/var/log/lynis/`)
- **rkhunter** — détection de rootkits
- **AIDE** — vérification d'intégrité des fichiers
- **Apache 2 + PHP** — durcissement (mod_evasive, mod_security2, expose_php, allow_url_fopen) ; `.htaccess` d'exemple fourni (voir plus bas)
- **MySQL** — installation sécurisée
- **Postfix** — MTA local (loopback only)
- **PAM / pwquality** — politique de mots de passe robuste
- **NTPsec** — synchronisation horaire sécurisée
- **sysstat / acct** — surveillance des activités système
- **debsums / apt-show-versions** — vérification d'intégrité des paquets

---

## Utilisation

```bash
git clone https://github.com/ohugonnot/debian-server-hardening.git
cd debian-server-hardening

# ADMIN_EMAIL est obligatoire : c'est l'adresse qui reçoit les alertes
# ADMIN_IP est votre IP, jamais bannie ; sudo efface SSH_CLIENT, d'où ce passage explicite
sudo ADMIN_EMAIL=vous@example.com ADMIN_IP="${SSH_CLIENT%% *}" bash security.sh
```

`sudo` efface `SSH_CLIENT` : on lit donc votre IP avant `sudo` et on la passe en `ADMIN_IP`, sinon le script s'arrête sans rien modifier (voir [Configuration](#configuration)).

---

## Ce que fait le script

- Vérifie que la version est Debian 12 (bookworm) ou 13 (trixie) et refuse de continuer sinon (les dépôts APT ne sont pas modifiés)
- Sécurise `sudo` (permissions sur `/etc/sudoers.d/`)
- Sur demande seulement (`SET_DNS=1`), remplace les DNS par Google DNS (`/etc/resolv.conf`, sauvegardé avant)
- Durcit la configuration SSH via un drop-in `/etc/ssh/sshd_config.d/00-hardening.conf` (port 666 par défaut, connexion par clé uniquement, chiffrements modernes), après `sshd -t` et vérification qu'une clé publique existe, puis contrôle que sshd écoute bien sur le nouveau port
- Filtre les DH params faibles dans `/etc/ssh/moduli` (>= 3071 bits)
- Configure NTPsec pour la synchronisation horaire
- Protège `/proc` via `hidepid=2,gid=proc` dans `/etc/fstab`
- Impose une politique de mots de passe robuste via `libpam-pwquality`
- Installe Apache 2, PHP (méta-paquets de la version Debian), MySQL/MariaDB, phpMyAdmin, certbot et composer
- Renomme l'alias phpMyAdmin pour éviter les scans automatiques
- Active mod_evasive (anti-DDoS) et mod_security2 (WAF) pour Apache
- Masque la version PHP (`expose_php = Off`, `allow_url_fopen = Off`)
- Configure UFW (entrant refusé par défaut sauf HTTP, HTTPS et SSH, sortant autorisé) et iptables (règles anti-scan, rate limiting SYN)
- Installe et configure PSAD (détection de scans de ports, blocage automatique à partir du niveau de danger 3, soit 150 paquets, pendant 600000 secondes ; `ADMIN_IP` n'est jamais bloquée par PSAD)
- Installe et configure fail2ban avec des jails pour SSH, Apache, phpMyAdmin, Postfix… (jail `mysqld-auth` désactivé par défaut)
- Installe Lynis (paquet Debian) et écrit son rapport dans `/var/log/lynis/` (rien n'est publié sur le web)
- Configure Postfix en mode loopback-only
- Ajuste l'umask à 027 dans `/etc/login.defs`
- Purge les paquets orphelins
- Installe debsums pour vérifier l'intégrité des paquets
- Remplace `/etc/issue` et `/etc/issue.net` par un bandeau d'avertissement neutre (« accès réservé aux utilisateurs autorisés ») ; adaptez-le à votre cadre juridique
- Active la comptabilité des processus (`acct`) et les statistiques système (`sysstat`)
- Installe et initialise AIDE pour la vérification d'intégrité des fichiers
- Installe rkhunter pour la détection de rootkits

---

## Configuration

Le script lit votre adresse e-mail dans la variable `ADMIN_EMAIL` et s'arrête tout de suite si elle manque ou n'est pas une adresse. Il n'y a plus de fichier à modifier à la main. L'adresse sert aux alertes PSAD, mod_evasive et rkhunter, et au mail de test Postfix. Elle est aussi écrite dans `destemail` de fail2ban, mais aucun jail n'envoie de mail par défaut.

```bash
sudo ADMIN_EMAIL=vous@example.com ADMIN_IP="${SSH_CLIENT%% *}" bash security.sh
```

Passez les variables sur la ligne `sudo` comme ci-dessus : `sudo` ne transmet pas les variables exportées dans votre shell, et il efface `SSH_CLIENT`.

PSAD et fail2ban bannissent tout seuls. Le script a donc besoin de votre IP (`ADMIN_IP`) pour ne jamais la bannir : il l'écrit dans `/etc/psad/auto_dl` (niveau de danger 0) et dans `ignoreip` de fail2ban, avec la commande ci-dessus.

`sudo` efface `SSH_CONNECTION` et `SSH_CLIENT` : sans `ADMIN_IP` passé sur la ligne de commande, le script s'arrête avec un message d'erreur avant de modifier quoi que ce soit. Pour exempter plusieurs adresses ou réseaux, remplacez la valeur par une liste séparée par des espaces, par exemple `ADMIN_IP="203.0.113.5 198.51.100.0/24"`. Une valeur invalide (octet supérieur à 255, préfixe `/33` ou plus en IPv4, `/129` ou plus en IPv6, caractère inattendu) est refusée avant toute modification.

`ADMIN_IP` n'est jamais bannie par PSAD ni par fail2ban, et la règle iptables anti-scan (`recent`, ports 25, 445, 1433 et 3389) l'ignore aussi (IPv4 seulement). Les autres règles (`connlimit`, `hashlimit` SYN) s'appliquent à elle comme aux autres.

Si votre IP change (connexion sans IP fixe), donnez le réseau de votre fournisseur ou gardez un accès console.

Le port SSH se choisit avec `SSH_PORT` (666 par défaut). Il est repris dans le drop-in sshd, dans UFW, dans la règle iptables anti-flood et dans le jail `sshd` de fail2ban :

```bash
sudo ADMIN_EMAIL=vous@example.com ADMIN_IP="${SSH_CLIENT%% *}" SSH_PORT=2222 bash security.sh
```

`SSH_PORT` s'écrit sans zéro en tête (`666`, pas `0666`). Les ports 25, 445, 1433 et 3389 sont refusés : le pare-feu du script s'en sert de pièges à scanners et bannit pendant 24 heures toute machine qui les contacte. Pour la même raison, le script s'arrête avant de modifier quoi que ce soit si sshd répond déjà sur l'un de ces ports : déplacez d'abord SSH sur un autre port, reconnectez-vous dessus, puis relancez.

Le script ne touche plus à `/etc/resolv.conf`. Pour passer quand même aux DNS Google (8.8.8.8 et 8.8.4.4) :

```bash
sudo ADMIN_EMAIL=vous@example.com ADMIN_IP="${SSH_CLIENT%% *}" SET_DNS=1 bash security.sh
```

### `.htaccess` (optionnel)

Le fichier `.htaccess` est un exemple à copier à la racine d'un site Apache 2.4 (il n'est pas appliqué par `security.sh`) : pas de listing de répertoire, blocage de `.htaccess`/`.htpasswd`, cache navigateur, compression, en-têtes de sécurité (`X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`). Il demande `AllowOverride All` et les modules `headers`, `expires`, `deflate`, `rewrite`.

---

## Avant de lancer le script

> **Attention :**
> - sshd écoute sur le nouveau port (666, ou `SSH_PORT`) **en plus** de l'ancien (22 en général). Le script ne ferme jamais l'ancien port : il continue d'écouter et reste ouvert dans UFW, y compris après un redémarrage, tant que vous ne l'avez pas fermé vous-même. Sont gardés : les ports de la configuration sshd, ceux de `ssh.socket` s'il est actif et ceux sur lesquels le sshd principal (`ssh.service`) écoute au moment du lancement (dont celui de votre session, si elle passe par lui). Les écoutes limitées à la machine elle-même (`127.0.0.1`, `::1`) ne sont pas gardées. Le jail `sshd` de fail2ban les surveille aussi.
> - Avant de fermer votre session, ouvrez un second terminal et testez une connexion sur le nouveau port (`ssh -p 666 ...`). Si elle échoue, le firewall de votre hébergeur bloque sans doute ce port : l'ancien port vous laisse le temps de corriger.
> - Quand la connexion sur le nouveau port fonctionne, fermez l'ancien (ici 22) : `sudo sed -i '/^Port 22$/d' /etc/ssh/sshd_config.d/00-hardening.conf && sudo systemctl reload ssh && sudo ufw delete allow 22/tcp`. Le script affiche cette commande dès que le pare-feu est activé, puis à la fin. Si l'ancien port vient d'une ligne `Port` de `/etc/ssh/sshd_config`, retirez-la aussi.
> - Le script vérifie que sshd écoute sur le nouveau port et sur chaque ancien port gardé. Si ce n'est pas le cas (port déjà pris, rechargement ou redémarrage de sshd en échec), il remet l'ancienne configuration SSH, réactive `ssh.socket` s'il l'avait désactivé, s'arrête et n'active pas le pare-feu.
> - La connexion SSH par mot de passe est **désactivée** (clé uniquement). Le script s'arrête avant de toucher à sshd s'il ne trouve aucune clé publique dans `authorized_keys` de root ou de `$SUDO_USER` ; testez quand même une connexion par clé dans un second terminal.
> - Gardez un accès console de secours pendant toute l'exécution.

## Ce que le script modifie / écrase

| Élément | Effet |
|---|---|
| `/etc/ssh/sshd_config.d/00-hardening.conf` | créé (ancienne version sauvegardée en `.bak.*`) ; `/etc/ssh/sshd_config` n'est plus modifié. Les anciens ports (configuration sshd, `ssh.socket`, ports où sshd écoute au lancement) y sont ajoutés (lignes `Port`) à côté du nouveau. Rechargement par `systemctl reload ssh`. Si `ssh.socket` est actif ou activé, `ssh.socket` et `ssh.service` sont arrêtés, `ssh.socket` est désactivé, puis `ssh.service` est activé et démarré (les sessions ouvertes survivent). |
| `/etc/ssh/moduli` | filtré (>= 3071 bits), sauvegarde horodatée |
| `/etc/resolv.conf` | inchangé par défaut ; avec `SET_DNS=1`, **écrasé** : DNS Google (8.8.8.8 / 8.8.4.4), sauvegarde horodatée |
| `/etc/fstab` | ligne `proc ... hidepid=2,gid=proc` **ajoutée** (groupe `proc` créé s'il manque) ; effet au prochain montage/redémarrage. Si `/etc/fstab` monte déjà `/proc`, rien n'est ajouté. |
| `/etc/issue`, `/etc/issue.net` | **écrasés** (sans sauvegarde) par le bandeau neutre ; `/etc/issue` est aussi affiché par SSH (`Banner`) |
| `/etc/apt/sources.list` | **plus touché** (les anciennes versions du script l'écrasaient avec bookworm) |
| `/etc/ntpsec/ntp.conf`, `/etc/pam.d/common-password`, `/etc/psad/psad.conf` | modifiés, sauvegardes horodatées |
| `/etc/login.defs` | `UMASK 027` (sans sauvegarde) |
| `/etc/apache2/mods-enabled/evasive.conf` | **écrasé** ; `/etc/phpmyadmin/apache.conf` : alias `/bdd` ; `php.ini` : `expose_php`, `allow_url_fopen` |
| `/etc/postfix/main.cf` | `inet_interfaces`, `smtpd_banner` ; le script **envoie un mail de test** à `ADMIN_EMAIL` |
| `/etc/fail2ban/` | `jail.local` (avec `ADMIN_EMAIL` dans `destemail`), filtres `phpmyadmin`/`scan-mysql`, action `scan` et `banaction.sh`/`unbanaction.sh` copiés |
| iptables / UFW | règles ajoutées (non persistantes pour iptables) ; UFW activé avec `--force` |

Deux étapes posent encore des questions au clavier : `gpg --full-generate-key` et `mariadb-secure-installation`. Pour lancer le script sans personne devant l'écran, sautez-les :

```bash
sudo ADMIN_EMAIL=vous@example.com ADMIN_IP="${SSH_CLIENT%% *}" SKIP_GPG=1 SKIP_MYSQL_SECURE=1 bash security.sh
```

| Variable | Effet |
|---|---|
| `SKIP_GPG=1` | ne génère pas de clé GPG |
| `SKIP_MYSQL_SECURE=1` | ne lance pas `mariadb-secure-installation` (à lancer à la main ensuite, sinon MariaDB garde ses réglages d'installation) |

Tous les `apt-get install` passent maintenant avec `-y`, et `apt-get update` est lancé avant la première installation.

## Rollback (revenir en arrière)

Lancez ces commandes en root, depuis la console de secours si SSH ne répond plus. Chaque bloc est indépendant : prenez seulement ceux dont vous avez besoin.

Le script garde une copie datée de plusieurs fichiers, par exemple `/etc/fstab.20250131120000`. Dans les commandes, remplacez `AAAAMMJJHHMMSS` par la date de la copie à reprendre (la commande `ls` de chaque bloc les affiche).

### Pare-feu (UFW et iptables)

À faire en premier si vous êtes bloqué dehors. `ufw disable` rouvre tout l'entrant. Les trois commandes `iptables` vident les règles ajoutées à la main par le script (elles disparaissent aussi au redémarrage). Elles vident aussi les bans en cours de fail2ban et de PSAD.

```bash
sudo ufw disable
sudo iptables -F INPUT
sudo iptables -F FORWARD
sudo iptables -t raw -F PREROUTING
```

Pour effacer aussi les règles enregistrées dans UFW : `sudo ufw --force reset`.

### fail2ban

```bash
sudo fail2ban-client unban --all
sudo systemctl disable --now fail2ban
sudo rm /etc/fail2ban/jail.local
sudo rm /etc/fail2ban/filter.d/scan-mysql.conf /etc/fail2ban/filter.d/phpmyadmin.conf
sudo rm /etc/fail2ban/action.d/scan.conf /etc/fail2ban/action.d/banaction.sh /etc/fail2ban/action.d/unbanaction.sh
```

Pour garder fail2ban avec ses réglages Debian d'origine, relancez-le ensuite : `sudo systemctl enable --now fail2ban`.

### PSAD

```bash
sudo psad --Flush
sudo systemctl disable --now psad
ls /etc/psad/psad.conf.*
sudo cp /etc/psad/psad.conf.AAAAMMJJHHMMSS /etc/psad/psad.conf
```

`psad --Flush` retire les IP que PSAD a bloquées.

### SSH

Sans le drop-in, sshd revient au port 22 et aux réglages de `/etc/ssh/sshd_config`. Si UFW reste actif, la première commande ouvre le port 22 avant le changement, sinon vous seriez bloqué dehors.

```bash
sudo ufw allow 22/tcp
sudo rm /etc/ssh/sshd_config.d/00-hardening.conf
sudo sshd -t
sudo systemctl reload ssh
ls /etc/ssh/moduli.*
sudo cp /etc/ssh/moduli.AAAAMMJJHHMMSS /etc/ssh/moduli
```

Gardez votre session ouverte et testez une nouvelle connexion sur le port 22 dans un second terminal.

### `/proc` (fstab)

```bash
sudo sed -i '/hidepid=2,gid=proc/d' /etc/fstab
sudo mount -o remount,hidepid=0 /proc
```

### umask

Sur Debian 12, la valeur d'origine est 022 :

```bash
sudo sed -i -E 's/^UMASK\s.*/UMASK\t\t022/' /etc/login.defs
```

Sur Debian 13, le fichier d'origine n'a pas de ligne `UMASK` et le script en ajoute une à la fin : il faut la supprimer.

```bash
sudo sed -i -E '/^UMASK\s/d' /etc/login.defs
```

### DNS

Seulement si le script a remplacé vos DNS dans `/etc/resolv.conf` :

```bash
ls /etc/resolv.conf.*
sudo cp /etc/resolv.conf.AAAAMMJJHHMMSS /etc/resolv.conf
```

### Ce qui n'a pas de sauvegarde

`/etc/issue`, `/etc/issue.net`, `/etc/apache2/mods-enabled/evasive.conf` et les `php.ini` sont modifiés sans copie. Les paquets installés restent en place : retirez-les avec `apt-get purge` si besoin.

## Limites connues et versions

- **Versions :** écrit pour Debian 12 (bookworm) et 13 (trixie) ; toute autre version est refusée. Les paquets PHP sont les méta-paquets de la distribution (`php`, `php-mysql`…), pas une version codée en dur. Ni l'une ni l'autre n'a été exécutée en entier.
- **Vérifié (syntaxe / simulation, sur une machine Debian 12) :** `bash -n`, `sshd -t` sur la configuration combinée (OpenSSH 9.2), `apache2 -t` sur le `.htaccess` (Apache 2.4), `fail2ban-client -t` et `fail2ban-regex` sur des lignes d'exemple (fail2ban 1.0.2).
- **Non vérifié :** les règles `iptables` (table `raw` pour les règles `PREROUTING`, hashlimit, `iptables -C` dans `banaction.sh`), `ufw`, PSAD, les installations `apt`, Postfix, AIDE, rkhunter, et tout le comportement sous Debian 13. Jamais exécuté non plus : le chemin `fail2ban-client reload` complet, la chaîne `f2b-scan` (seule la résolution de `<iptables>` a été contrôlée via `fail2ban-client -d`) et `sshd -t` n'était pas disponible dans la dernière passe de correction (seul le test de configuration fail2ban et `bash -n` l'ont été).
- **Pare-feu :** la cible SYNPROXY a été retirée (inutile depuis Linux 4.4, et avec `--notrack` elle bloquait les nouvelles connexions SSH/HTTP/HTTPS) ; `ufw default deny outgoing` n'est plus activé (il coupait tout le sortant) ; la ligne est commentée dans le script. Les règles iptables ne survivent pas à un redémarrage (pas d'`iptables-persistent`). L'action fail2ban `scan` ne gère que l'IPv4.
- **SSH :** avec `ssh.socket` (activation par socket), sshd ignore la directive `Port`. Le script désactive donc `ssh.socket` et laisse `ssh.service` écouter lui-même.
- **fail2ban :** le jail `phpmyadmin` lit `/var/log/auth.log` (échecs de connexion journalisés par phpMyAdmin via syslog) ; le script installe `rsyslog` car Debian 13 n'en a plus par défaut (PSAD et le jail `scan` lisent `/var/log/syslog`). Le jail `mysqld-auth` est désactivé : fail2ban refuse de démarrer si le fichier de log n'existe pas.
- **Relance :** relancer le script n'ajoute plus de doublon dans `/etc/fstab`, dans `ntp.conf` ni dans les règles iptables (chaque règle est testée avec `iptables -C` avant d'être ajoutée).
- **Autres :** `hidepid=2` masque les processus des autres utilisateurs ; certains outils de supervision peuvent en souffrir.

## Tests

`tests/config-tests.sh` vérifie les fichiers de configuration avec les vrais programmes : `sshd -T` (port, connexion par mot de passe coupée, root par clé seulement), `fail2ban-client -t`, et `fail2ban-regex` sur des lignes de log d'exemple pour les filtres `phpmyadmin` et `scan-mysql`. Le script installe des paquets et écrit dans `/etc` : il refuse de tourner hors d'un conteneur.

```bash
docker run --rm -v "$PWD":/repo:ro debian:12 bash /repo/tests/config-tests.sh
docker run --rm -v "$PWD":/repo:ro debian:13 bash /repo/tests/config-tests.sh
```

La CI lance ce script sur Debian 12 et Debian 13 à chaque push. Il ne lance pas `security.sh`.

## Avertissement

Ce script est fourni à titre éducatif. Adaptez-le à votre environnement avant de l'exécuter en production (interface réseau, ports, chemins, etc.).
