#!/bin/bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
export APT_LISTCHANGES_FRONTEND=none

# A changed conffile makes dpkg prompt, and with stdin at EOF apt aborts (rc=100): keep the local version
apt_get() {
    apt-get -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@"
}

[[ "$(id -u)" -ne 0 ]] && { echo "ERROR: run as root" >&2; exit 1; }

# The script copies its sibling files (sshd_config, jail.local...) by relative path
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 1

PRIMARY_IF=$(ip route show default | awk '/default/ { print $5; exit }')
SSH_PORT="${SSH_PORT:-666}"
# Ports sshd answered on before the change: sshd keeps them and ufw leaves them open until the admin closes them
PREVIOUS_SSH_PORTS=()

check_ssh_port() {
    ### No leading zero: sshd would read 0666 as 666 while this script, ufw and fail2ban keep the text as given
    if [[ ! "$SSH_PORT" =~ ^[1-9][0-9]{0,4}$ ]] || (( SSH_PORT > 65535 )); then
        echo "ERROR: SSH_PORT must be a port number between 1 and 65535, without leading zero (got '$SSH_PORT')" >&2
        exit 1
    fi
    ### configure_firewall bans for a day every client that sends a packet to these ports
    case "$SSH_PORT" in
        25|445|1433|3389)
            echo "ERROR: SSH_PORT $SSH_PORT is one of the port scan traps of the firewall (25, 445, 1433, 3389): every SSH client would be banned" >&2
            exit 1
            ;;
    esac
}

check_previous_ssh_ports() {
    ### Read before anything changes: the ports the admin can still reach right now
    local port sshd_pid live_ports sshd_ports socket_ports=""
    ### What sshd listens on right now, which outlives a config edited since its start. Not
    ### SSH_CONNECTION: sudo drops it. Loopback ports are no remote path and would go public
    ### Main sshd only: a second sshd (SFTP-only on its own port) or a session's forward is not ours to keep.
    ### MainPID 0 (stopped, or socket mode before a connection) matches nothing, and ssh.socket covers it
    sshd_pid=$(systemctl show -p MainPID --value ssh.service)
    live_ports=$(ss -Htlnp | awk -v pid="pid=$sshd_pid," 'index($0, pid) && $4 !~ /^(127\.|\[::1\])/ { sub(/.*:/, "", $4); print $4 }' | sort -u)
    sshd_ports=$(sshd -T | awk '$1 == "port" { print $2 }')
    ### A socket-activated sshd listens on the ports of ssh.socket, which sshd -T does not know
    if systemctl is-active --quiet ssh.socket; then
        socket_ports=$(systemctl show -p Listen --value ssh.socket | sed -n '/^\(127\.\|\[::1\]\)/d; s/.*:\([0-9]\+\) (Stream)$/\1/p')
    fi
    for port in $sshd_ports $socket_ports $live_ports; do
        if [[ "$port" == "$SSH_PORT" || " ${PREVIOUS_SSH_PORTS[*]} " == *" $port "* ]]; then
            continue
        fi
        ### Refused rather than left out of the trap: a run that changes nothing cannot lock anyone out
        case "$port" in
            25|445|1433|3389)
                echo "ERROR: sshd answers on port $port, one of the port scan traps of the firewall (25, 445, 1433, 3389): this session would be cut and its IP banned for a day" >&2
                echo "       Move SSH to another port first, log in again on it, then run this script. Nothing was changed." >&2
                exit 1
                ;;
        esac
        PREVIOUS_SSH_PORTS+=("$port")
    done
}

check_debian_version() {
    ### Refuse to run on an untested release; /etc/apt/sources.list is left untouched
    local codename
    codename=$(. /etc/os-release && echo "${VERSION_CODENAME:-unknown}")
    case "$codename" in
        bookworm|trixie) echo "Debian $codename detected" ;;
        *) echo "ERROR: unsupported release '$codename' (expected bookworm or trixie)" >&2; exit 1 ;;
    esac
}

check_admin_email() {
    ### The address is pasted into sed expressions and config files: plain address characters only.
    ### No leading "-": mail(1) would read it as an option and stop the run halfway
    if [[ ! "${ADMIN_EMAIL:-}" =~ ^[A-Za-z0-9._%+][A-Za-z0-9._%+-]*@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$ ]]; then
        echo "ERREUR : ADMIN_EMAIL est absente ou n'est pas une adresse e-mail (reçu : '${ADMIN_EMAIL:-}'). Elle reçoit les alertes :" >&2
        # shellcheck disable=SC2016
        echo '         sudo ADMIN_EMAIL=admin@example.com ADMIN_IP="${SSH_CLIENT%% *}" bash security.sh' >&2
        exit 1
    fi
}

is_ipv6_address() {
    ### At most one "::", 1 to 4 hex digits per group, 8 groups in full or at most 7 around a "::"
    local address=$1 before=$1 after="" part group groups_count=0 compressed=0
    local -a groups
    [[ "$address" =~ ^[0-9a-fA-F:]+$ && "$address" != *:::* ]] || return 1
    if [[ "$address" == *::* ]]; then
        compressed=1 before=${address%%::*} after=${address#*::}
        [[ "$after" != *::* ]] || return 1
    fi
    for part in "$before" "$after"; do
        [[ -n "$part" ]] || continue
        # "read" drops a trailing empty group: catch ":ffff" and "1::2:" here
        [[ "$part" != :* && "$part" != *: ]] || return 1
        IFS=: read -ra groups <<< "$part"
        for group in "${groups[@]}"; do
            [[ "$group" =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1
        done
        groups_count=$((groups_count + ${#groups[@]}))
    done
    (( compressed )) && (( groups_count <= 7 )) || (( ! compressed && groups_count == 8 ))
}

is_ip_or_network() {
    ### IPv4 or IPv6, with an optional /prefix; iptables, psad and fail2ban choke on 999.1.1.1 or /64 on IPv4
    ### No leading zeros: iptables reads 010 as octal (010.001.002.003 becomes 8.1.2.3) and fails on 08
    local entry=$1 address=${1%%/*} prefix="" number='(0|[1-9][0-9]{0,2})'
    if [[ "$entry" == */* ]]; then
        prefix=${entry#*/}
        [[ "$prefix" =~ ^$number$ ]] || return 1
    fi
    if [[ "$address" =~ ^$number\.$number\.$number\.$number$ ]]; then
        (( BASH_REMATCH[1] <= 255 && BASH_REMATCH[2] <= 255 && BASH_REMATCH[3] <= 255 && BASH_REMATCH[4] <= 255 )) || return 1
        [[ -z "$prefix" ]] || (( prefix <= 32 ))
    elif is_ipv6_address "$address"; then
        [[ -z "$prefix" ]] || (( prefix <= 128 ))
    else
        return 1
    fi
}

resolve_admin_ip() {
    ### psad and fail2ban ban on their own: the admin address must be known before they start
    local session="${SSH_CONNECTION:-${SSH_CLIENT:-}}"
    ADMIN_IP="${ADMIN_IP:-${session%% *}}"
    local ip valid=1
    [[ -n "${ADMIN_IP// /}" && "$ADMIN_IP" =~ ^[0-9a-fA-F:./\ ]+$ ]] || valid=0
    if (( valid )); then
        for ip in $ADMIN_IP; do
            is_ip_or_network "$ip" || valid=0
        done
    fi
    if (( ! valid )); then
        echo "ERREUR : ADMIN_IP est absente ou n'est pas une liste d'adresses IPv4/IPv6 valides, séparées par des espaces (reçu : '$ADMIN_IP')." >&2
        echo "         Cette adresse n'est jamais bannie par psad ni fail2ban. sudo efface SSH_CLIENT : passez-la sur la ligne de commande :" >&2
        # shellcheck disable=SC2016
        echo '         sudo ADMIN_EMAIL=admin@example.com ADMIN_IP="${SSH_CLIENT%% *}" bash security.sh' >&2
        exit 1
    fi
}

harden_sudo() {
    ### A fresh image has no package index yet, and not always sudo
    apt-get update
    apt_get install -y sudo

    ### Secure SUDO
    chmod 710 /etc/sudoers.d/

    ### Install package apt-show-versions for patch management purposes [PKGS-7394]
    apt_get install -y apt-show-versions

    ### Replace DNS by GOOGLE dns, only on request: the resolver set by the host or the provider is kept by default
    if [[ "${SET_DNS:-0}" == 1 ]]; then
        cp --preserve /etc/resolv.conf "/etc/resolv.conf.$(date +"%Y%m%d%H%M%S")"
        cat <<EOT > /etc/resolv.conf
nameserver 8.8.8.8
nameserver 8.8.4.4
EOT
    fi
}

generate_gpg_key() {
    ### installer la lib pour encrypter
    apt_get install -y gnupg
    ### gpg asks its questions on the terminal: SKIP_GPG=1 for a run without one
    if [[ "${SKIP_GPG:-0}" == 1 ]]; then
        echo "SKIP_GPG=1: no GPG key generated"
        return
    fi
    gpg --full-generate-key
}

has_ssh_key() {
    local home
    home=$(getent passwd "$1" | cut -d: -f6)
    [[ -n "$home" && -r "$home/.ssh/authorized_keys" ]] || return 1
    ### Ignore commentaires et lignes à options command= (ex. cloud-init « login as user X » : clé inutilisable pour une session)
    grep -v -E '^[[:space:]]*#|command=' "$home/.ssh/authorized_keys" | grep -qE '(ssh-(rsa|ed25519|dss)|ecdsa-sha2-)'
}

sshd_listens_on() {
    ### Every listener must be sshd: another daemon holding the port in one address family leaves sshd on IPv4 or IPv6 only
    local listeners
    listeners=$(ss -Hltnp "sport = :$1")
    [[ -n "$listeners" ]] && ! grep -qv '"sshd"' <<< "$listeners"
}

wait_for_sshd_on() {
    ### reload returns before sshd has bound its new port
    for _ in {1..20}; do
        if sshd_listens_on "$1"; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

restore_ssh_dropin() {
    local dropin="$1" backup="$2"
    rm -f "$dropin"
    if [[ -e "$backup" ]]; then
        mv "$backup" "$dropin"
    fi
}

harden_ssh() {
    ### sshd_config.d/00-hardening.conf passe avant sshd_config (premier match gagne) et ne duplique pas "Subsystem"
    local dropin=/etc/ssh/sshd_config.d/00-hardening.conf
    local target_user="${SUDO_USER:-root}"

    ### PasswordAuthentication passe à "no" : sans clé autorisée, plus aucune connexion possible
    if ! has_ssh_key "$target_user"; then
        echo "ERROR: no usable public key found in authorized_keys of '$target_user' (SUDO_USER, or root if none)." >&2
        echo "       Add one (ssh-copy-id) and test a key login before running this script." >&2
        exit 1
    fi

    mkdir -p /etc/ssh/sshd_config.d
    local backup
    backup="$dropin.bak.$(date +"%Y%m%d%H%M%S")"
    if [[ -e "$dropin" ]]; then
        cp --preserve "$dropin" "$backup"
    fi
    sed "s/^Port .*/Port $SSH_PORT/" sshd_config > "$dropin"
    if ! sshd -t; then
        restore_ssh_dropin "$dropin" "$backup"
        echo "ERROR: sshd -t failed, previous state restored, sshd not reloaded" >&2
        exit 1
    fi
    ### sshd keeps its previous ports: a firewall that only allows them (ufw already active, hosting provider) cannot lock the admin out
    local port kept_ports
    kept_ports=$(sshd -T | awk '$1 == "port" { print $2 }')
    for port in "${PREVIOUS_SSH_PORTS[@]}"; do
        ### Port lines add up across files: a second one for the same port makes sshd fail to bind it twice
        if ! grep -qx "$port" <<< "$kept_ports"; then
            sed -i "/^Port $SSH_PORT\$/a Port $port" "$dropin"
        fi
    done
    ### "|| true": a failed reload or start must reach the check below, which restores the previous state
    local socket_activated=false service_was_enabled=false
    if systemctl is-active --quiet ssh.socket || systemctl is-enabled --quiet ssh.socket 2>/dev/null; then
        socket_activated=true
        if systemctl is-enabled --quiet ssh.service 2>/dev/null; then
            service_was_enabled=true
        fi
        ### A socket-activated sshd inherits the socket of ssh.socket and ignores Port: give the port back to sshd itself
        ### Stopped first: on Debian 13, "enable" on the running socket-activated service makes systemd lose track of its sshd, which keeps the old port busy
        systemctl stop ssh.socket ssh.service
        if systemctl disable ssh.socket && systemctl enable ssh.service; then
            systemctl start ssh.service || true
        fi
    else
        ### reload (pas restart) : le démon reste vivant même si quelque chose cloche
        systemctl reload ssh || true
    fi
    local unbound_port=""
    for port in "$SSH_PORT" "${PREVIOUS_SSH_PORTS[@]}"; do
        if ! wait_for_sshd_on "$port"; then
            unbound_port=$port
            break
        fi
    done
    if [[ -n "$unbound_port" ]]; then
        echo "ERROR: sshd is not listening on port $unbound_port: previous SSH configuration restored, firewall left untouched" >&2
        restore_ssh_dropin "$dropin" "$backup"
        if [[ "$socket_activated" == true ]]; then
            systemctl stop ssh.service || true
            if [[ "$service_was_enabled" == false ]]; then
                systemctl disable ssh.service || true
            fi
            systemctl enable --now ssh.socket
        else
            ### restart, not reload: sshd exits when it cannot bind the new port
            systemctl restart ssh.service
        fi
        exit 1
    fi

    ### Augmenter la sécurité de l'encryptage SSH
    cp --preserve /etc/ssh/moduli "/etc/ssh/moduli.$(date +"%Y%m%d%H%M%S")"
    awk '$5 >= 3071' /etc/ssh/moduli | tee /etc/ssh/moduli.tmp
    mv /etc/ssh/moduli.tmp /etc/ssh/moduli
}

configure_ntp() {
    ### Installer NTPsec et lui donner une règle de pool
    apt_get install -y ntpsec
    ### On a rerun the sed below would comment out the pool line added by the first run
    if ! grep -q '^pool pool\.ntp\.org iburst' /etc/ntpsec/ntp.conf; then
        cp --preserve /etc/ntpsec/ntp.conf "/etc/ntpsec/ntp.conf.$(date +"%Y%m%d%H%M%S")"
        sed -i -r -e "s/^((server|pool).*)/# \1         # commented by $(whoami) on $(date +"%Y-%m-%d @ %H:%M:%S")/" /etc/ntpsec/ntp.conf
        echo -e "\npool pool.ntp.org iburst         # added by $(whoami) on $(date +"%Y-%m-%d @ %H:%M:%S")" | tee -a /etc/ntpsec/ntp.conf
    fi
    service ntpsec restart
}

harden_proc() {
    ### Sécurisé le PROC (le groupe "proc" doit exister, sinon l'entrée fstab échoue au montage)
    getent group proc > /dev/null || groupadd --system proc
    if ! awk '$1 !~ /^#/ && $2 == "/proc" { found = 1 } END { exit !found }' /etc/fstab; then
        cp --preserve /etc/fstab "/etc/fstab.$(date +"%Y%m%d%H%M%S")"
        echo -e "\nproc     /proc     proc     defaults,hidepid=2,gid=proc     0     0         # added by $(whoami) on $(date +"%Y-%m-%d @ %H:%M:%S")" | tee -a /etc/fstab
    fi
}

configure_password_policy() {
    ### Imposer des mot de passes robustes
    apt_get install -y libpam-pwquality
    cp --preserve /etc/pam.d/common-password "/etc/pam.d/common-password.$(date +"%Y%m%d%H%M%S")"
    sed -i -r -e "s/^(password\s+requisite\s+pam_pwquality.so)(.*)$/# \1\2         # commented by $(whoami) on $(date +"%Y-%m-%d @ %H:%M:%S")\n\1 retry=3 minlen=10 difok=3 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1 maxrepeat=3 gecoschec         # added by $(whoami) on $(date +"%Y-%m-%d @ %H:%M:%S")/" /etc/pam.d/common-password
}

install_web_stack() {
    ### Install PHP + Apache + MYSQL Server + PHPMYADMIN + certbot + composer
    apt-get update
    apt_get upgrade -y
    apt_get install -y --no-install-recommends apache2 default-mysql-server sudo
    ### A dialogue: SKIP_MYSQL_SECURE=1 for a run without a terminal. Debian 13 no longer ships the mysql_secure_installation name
    if [[ "${SKIP_MYSQL_SECURE:-0}" == 1 ]]; then
        echo "SKIP_MYSQL_SECURE=1: mariadb-secure-installation not run"
    else
        mariadb-secure-installation
    fi
    apt_get install -y --no-install-recommends php libapache2-mod-php php-mysql php-curl php-gd php-intl php-sqlite3 php-gmp php-mbstring php-xml php-zip php-apcu
    a2enmod rewrite
    apt_get install -y phpmyadmin
    apt_get install -y certbot
    apt_get install -y composer
    ### Renommer le phpmyadmin pour eviter les scan et les tentatives de bruteforce
    sed -i 's/Alias .*/Alias \/bdd \/usr\/share\/phpmyadmin/g' /etc/phpmyadmin/apache.conf
    service apache2 restart

    ### Apache 2 module anti DDOS
    apt_get install -y --no-install-recommends apache2-utils libapache2-mod-evasive
    cat << EOT > /etc/apache2/mods-enabled/evasive.conf
<IfModule mod_evasive20.c>
DOSHashTableSize 3097
DOSPageCount 20
DOSSiteCount 100
DOSPageInterval 1
DOSSiteInterval 1
DOSBlockingPeriod 10
DOSEmailNotify $ADMIN_EMAIL
DOSLogDir "/var/log/apache2/"
</IfModule>
EOT
    systemctl reload apache2

    ### Apache 2 mode security
    apt_get install -y libapache2-mod-security2
    service apache2 restart

    ### Ne pas exposer PHP
    sed -i 's/#\?expose_php.*/expose_php = Off/g' /etc/php/*/*/php.ini
    ### disable downloads via PHP
    sed -i 's/#\?allow_url_fopen.*/allow_url_fopen = Off/g' /etc/php/*/*/php.ini
}

iptables_once() {
    ### Same arguments as "iptables -A": a rule that is already there is not appended again on a rerun
    if ! iptables "${@/#-A/-C}" 2>/dev/null; then
        iptables "$@"
    fi
}

configure_firewall() {
    ### Installer et configurer le firewall
    apt_get install -y ufw iptables
    iptables_once -A INPUT -m state --state INVALID -j DROP
    # paquet avec SYN et FIN à la fois
    iptables_once -t raw -A PREROUTING -p tcp -m tcp --tcp-flags FIN,SYN FIN,SYN -j DROP
    # paquet avec SYN et RST à la fois
    iptables_once -t raw -A PREROUTING -p tcp -m tcp --tcp-flags SYN,RST SYN,RST -j DROP
    # paquet avec FIN et RST à la fois
    iptables_once -t raw -A PREROUTING -p tcp -m tcp --tcp-flags FIN,RST FIN,RST -j DROP
    # paquet avec FIN mais sans ACK
    iptables_once -t raw -A PREROUTING -p tcp -m tcp --tcp-flags FIN,ACK FIN -j DROP
    # paquet avec URG mais sans ACK
    iptables_once -t raw -A PREROUTING -p tcp -m tcp --tcp-flags ACK,URG URG -j DROP
    # paquet avec PSH mais sans ACK
    iptables_once -t raw -A PREROUTING -p tcp -m tcp --tcp-flags PSH,ACK PSH -j DROP
    # paquet avec tous les flags à 1 <=> XMAS scan dans Nmap
    iptables_once -t raw -A PREROUTING -p tcp -m tcp --tcp-flags FIN,SYN,RST,PSH,ACK,URG FIN,SYN,RST,PSH,ACK,URG -j DROP
    # paquet avec tous les flags à 0 <=> Null scan dans Nmap
    iptables_once -t raw -A PREROUTING -p tcp -m tcp --tcp-flags FIN,SYN,RST,PSH,ACK,URG NONE -j DROP
    # paquet avec FIN,PSH, et URG mais sans SYN, RST ou ACK
    iptables_once -t raw -A PREROUTING -p tcp -m tcp --tcp-flags FIN,SYN,RST,PSH,ACK,URG FIN,PSH,URG -j DROP
    # paquet avec FIN,SYN,PSH,URG mais sans ACK ou RST
    iptables_once -t raw -A PREROUTING -p tcp -m tcp --tcp-flags FIN,SYN,RST,PSH,ACK,URG FIN,SYN,PSH,URG -j DROP
    # paquet avec FIN,SYN,RST,ACK,URG à 1 mais pas PSH
    iptables_once -t raw -A PREROUTING -p tcp -m tcp --tcp-flags FIN,SYN,RST,PSH,ACK,URG FIN,SYN,RST,ACK,URG -j DROP
    iptables_once -A INPUT -m recent --rcheck --seconds 86400 --name portscan --mask 255.255.255.255 --rsource -j DROP
    iptables_once -A INPUT -m recent --remove --name portscan --mask 255.255.255.255 --rsource
    ### Same exemption as psad and fail2ban. RETURN, not ACCEPT: the admin must not get these ports opened. iptables is IPv4 only
    ### On a rerun with a new ADMIN_IP the RETURN must go before the "--set" rule, where an append would never apply
    local admin_entry set_rule_number
    for admin_entry in $ADMIN_IP; do
        [[ "$admin_entry" == *:* ]] && continue
        iptables -C INPUT -s "$admin_entry" -p tcp -m multiport --dports 25,445,1433,3389 -j RETURN 2>/dev/null && continue
        # "iptables -S" prints the policy line first, so its line numbers are rule numbers plus one
        ### awk, not grep: under pipefail a grep with no match (first run) would end the script
        set_rule_number=$(iptables -S INPUT | awk '/recent --set --name portscan/ && !n { n = NR } END { print n }')
        if [[ -n "$set_rule_number" ]]; then
            iptables -I INPUT $((set_rule_number - 1)) -s "$admin_entry" -p tcp -m multiport --dports 25,445,1433,3389 -j RETURN
        else
            iptables -A INPUT -s "$admin_entry" -p tcp -m multiport --dports 25,445,1433,3389 -j RETURN
        fi
    done
    iptables_once -A INPUT -p tcp -m multiport --dports 25,445,1433,3389 -m recent --set --name portscan --mask 255.255.255.255 --rsource -j DROP
    iptables_once -t raw -A PREROUTING -f -j DROP
    ### The kernel caps the hash table at 1048576 buckets: a larger value is stored capped and never matches "iptables -C"
    iptables_once -t raw -A PREROUTING -i "$PRIMARY_IF" -p tcp -m tcp --syn -m multiport --dports "$SSH_PORT,80,443" -m hashlimit --hashlimit-above 200/sec --hashlimit-burst 1000 --hashlimit-mode srcip --hashlimit-name syn --hashlimit-htable-size 1048576 --hashlimit-srcmask 24 -j DROP
    iptables_once -A INPUT -i "$PRIMARY_IF" -p tcp -m connlimit --connlimit-above 100 -j REJECT
    ### Last stop before the firewall closes every other port
    if ! sshd_listens_on "$SSH_PORT"; then
        echo "ERROR: sshd is not listening on port $SSH_PORT: ufw not enabled, it would lock SSH out" >&2
        exit 1
    fi
    ufw logging off
    ufw default deny incoming
    ufw default allow outgoing
    # Ne PAS passer en "deny outgoing" sans avoir vérifié la liste des règles "allow out" ci-dessous : tout le sortant non listé serait coupé
    # ufw default deny outgoing

    ufw allow out 123/udp comment 'allow npd out'
    ufw allow out 53 comment 'allow npd out'
    ufw allow out http comment 'allow HTTP traffic'
    ufw allow out https comment 'allow HTTPS traffic'
    ufw allow out ftp comment 'allow FTP traffic'
    ufw allow out ssh comment  'allow ssh backup'
    ufw allow out 666/tcp comment 'allow ssh devil'
    ufw allow out whois comment 'allow whois'
    ufw allow out 68 comment 'allow the DHCP client to update'
    ufw allow out mail comment 'allow the mail'
    ufw allow out 465/tcp comment 'allow the mail'
    ufw allow out 587/tcp comment 'allow the mail'

    ufw allow http comment 'allow HTTP traffic'
    ufw allow https comment 'allow HTTPS traffic'
    ufw allow "$SSH_PORT/tcp" comment 'allow ssh'
    local port
    for port in "${PREVIOUS_SSH_PORTS[@]}"; do
        ufw allow "$port/tcp" comment 'previous ssh port'
    done
    ufw --force enable
    ### Printed here too: a later step may abort before the reminder at the end of the run
    remind_previous_ssh_ports
    iptables_once -A INPUT -j LOG --log-tcp-options --log-prefix "[IPTABLES] "
    iptables_once -A FORWARD -j LOG --log-tcp-options --log-prefix "[IPTABLES] "

    ufw reload
}

configure_psad() {
    # PSAD
    ### wget: psad --sig-update shells out to it and the minimal images lack it
    apt_get install -y psad rsyslog wget
    cp --preserve /etc/psad/psad.conf "/etc/psad/psad.conf.$(date +"%Y%m%d%H%M%S")"
    sed -i "s/EMAIL_ADDRESSES .*/EMAIL_ADDRESSES             $ADMIN_EMAIL;/g" /etc/psad/psad.conf
    sed -i "s/HOSTNAME .*/HOSTNAME             $HOSTNAME;/g" /etc/psad/psad.conf
    sed -i "s/ENABLE_AUTO_IDS .*/ENABLE_AUTO_IDS             Y;/g" /etc/psad/psad.conf
    sed -i "s/ENABLE_AUTO_IDS_EMAILS .*/ENABLE_AUTO_IDS_EMAILS             Y;/g" /etc/psad/psad.conf
    sed -i "s/IPTABLES_BLOCK_METHOD .*/IPTABLES_BLOCK_METHOD             Y;/g" /etc/psad/psad.conf
    #sed -i "s/IMPORT_OLD_SCANS .*/IMPORT_OLD_SCANS             Y;/g" /etc/psad/psad.conf
    sed -i "s/EXPECT_TCP_OPTIONS .*/EXPECT_TCP_OPTIONS             Y;/g" /etc/psad/psad.conf
    ### Level 1 is 5 logged packets on 2 ports: two mistyped connection attempts with their SYN retries would be blocked for a week. Level 3 is 150 packets
    sed -i "s/AUTO_IDS_DANGER_LEVEL .*/AUTO_IDS_DANGER_LEVEL       3;/g" /etc/psad/psad.conf
    sed -i "s/EMAIL_ALERT_DANGER_LEVEL .*/EMAIL_ALERT_DANGER_LEVEL       3;/g" /etc/psad/psad.conf
    sed -i "s/AUTO_BLOCK_TIMEOUT .*/AUTO_BLOCK_TIMEOUT       600000;/g" /etc/psad/psad.conf
    sed -i "s|IPT_SYSLOG_FILE .*|IPT_SYSLOG_FILE        /var/log/syslog;|g" /etc/psad/psad.conf

    ### Danger level 0: psad never blocks these addresses
    local ip
    for ip in $ADMIN_IP; do
        if ! awk -v ip="$ip" '$1 == ip { found = 1 } END { exit !found }' /etc/psad/auto_dl; then
            echo "$ip    0;" >> /etc/psad/auto_dl
        fi
    done

    ### A download failure (rc 2) keeps the packaged signatures and must not stop the run
    psad --sig-update || echo "WARN: psad --sig-update failed (rc $?), keeping the packaged signatures" >&2
    ### Not "psad -R": it starts daemons outside systemd, which then make "service psad start" fail and set -e abort
    systemctl restart psad
}

configure_fail2ban() {
    ### FAIL2BAN
    apt_get install -y fail2ban
    cp jail.local /etc/fail2ban/
    local jail_ports
    jail_ports=$(printf ',%s' "$SSH_PORT" "${PREVIOUS_SSH_PORTS[@]}")
    sed -i "/^\[sshd\]/,/^$/ s/^port .*/port    = ${jail_ports#,}/" /etc/fail2ban/jail.local
    sed -i "s/^destemail = .*/destemail = $ADMIN_EMAIL/" /etc/fail2ban/jail.local
    cp scan-mysql.conf /etc/fail2ban/filter.d/
    cp phpmyadmin.conf /etc/fail2ban/filter.d/
    cp scan.conf /etc/fail2ban/action.d/
    install -m 755 banaction.sh unbanaction.sh /etc/fail2ban/action.d/

    ### IPs jamais bannies : ADMIN_IP="1.2.3.4 5.6.7.8" bash security.sh ; par défaut l'IP de la session SSH en cours
    sed -i "s|^ignoreip = .*|& $ADMIN_IP|" /etc/fail2ban/jail.local
    echo "fail2ban ignoreip += $ADMIN_IP"

    ### Les jails postfix lisent /var/log/mail.log, créé plus tard par rsyslog/postfix : sans ce fichier le reload échoue
    [[ -e /var/log/mail.log ]] || install -m 640 -o root -g adm /dev/null /var/log/mail.log

    service fail2ban start
    fail2ban-client reload
}

install_lynis() {
    ### Lynis (paquet Debian) : rapport en local, rien n'est publié sur le web
    apt_get install -y lynis
    mkdir -p /var/log/lynis
    chmod 750 /var/log/lynis
    lynis audit system --no-colors --quiet --logfile /var/log/lynis/lynis.log --report-file /var/log/lynis/lynis-report.dat || true
}

configure_postfix() {
    ### Mail
    apt_get install -y mailutils postfix
    sed -i "s/inet_interfaces.*/inet_interfaces = loopback-only/g" /etc/postfix/main.cf
    sed -i 's/smtpd_banner.*/smtpd_banner = $myhostname ESMTP/g' /etc/postfix/main.cf
    systemctl restart postfix
    echo "This is the body of the email" | mail -s "This is the subject line" "$ADMIN_EMAIL"
}

configure_login_policy() {
    ### Changer la sécurité des login en 027
    if grep -qE '^UMASK\s' /etc/login.defs; then
        sed -i -E 's/^UMASK\s.*/UMASK\t\t027/' /etc/login.defs
    else
        ### Debian 13 ships login.defs without a UMASK line
        printf 'UMASK\t\t027\n' >> /etc/login.defs
    fi
}

cleanup_packages() {
    ### Purges les packets non utilisés
    mapfile -t rc_pkgs < <(dpkg --list | awk '/^rc/ { print $2 }')
    if [[ ${#rc_pkgs[@]} -gt 0 ]]; then
        apt-get purge -y "${rc_pkgs[@]}"
    fi

    ### Vérificateur de package
    apt_get install -y debsums
    local changed_files changed_pkgs
    changed_files=$(debsums -c 2>&1 | sed -e "s/.*file \(.*\) (.*/\1/g" || true)
    if [[ -n "$changed_files" ]]; then
        # shellcheck disable=SC2086
        changed_pkgs=$(dpkg-query -S $changed_files 2>/dev/null | cut -d: -f1 | sort -u || true)
        if [[ -n "$changed_pkgs" ]]; then
            # shellcheck disable=SC2086
            apt_get install -y --reinstall $changed_pkgs
        fi
    fi
}

configure_banners() {
    ## Add a legal banner to /etc/issue, to warn unauthorized users [BANN-7126]
    echo "Acces reserve aux utilisateurs autorises. Les connexions sont journalisees." > /etc/issue

    ## Add legal banner to /etc/issue.net, to warn unauthorized users [BANN-7130]
    echo "Acces reserve aux utilisateurs autorises. Les connexions sont journalisees." > /etc/issue.net
}

configure_monitoring() {
    ### Surveiller les users
    apt_get install -y acct
    touch /var/log/pacct
    accton /var/log/pacct
    /etc/init.d/acct start

    ## Enable sysstat to collect accounting (no results) [ACCT-9626]
    apt_get install -y sysstat
    sed -i 's/ENABLED="false"/ENABLED="true"/' /etc/default/sysstat
}

install_aide() {
    ### AIDE for check integrity config file
    apt_get install -y aide aide-common
    aideinit -y -f
    ## pour tester l'integrité ensuite
    ### aide --check exits 1 to 7 when files differ from the database: a result, not a failure (14 and above are errors)
    local check_status=0
    aide --config /etc/aide/aide.conf --check || check_status=$?
    if (( check_status > 7 )); then
        echo "ERROR: aide --check failed (exit code $check_status)" >&2
        exit 1
    fi
    ## pour accepter des changements : aideinit -y -f
}

install_rkhunter() {
    ### Rkhunter anti rootkit
    apt_get install -y rkhunter
    sed -i "s/#\?MAIL-ON-WARNING.*/MAIL-ON-WARNING=$ADMIN_EMAIL/g" /etc/rkhunter.conf
    service ssh restart
    rkhunter --propupdate
    local rkhunter_rc=0 rkhunter_log=/var/log/rkhunter.log run_start log_is_fresh=0
    run_start=$(mktemp)
    rkhunter -c --sk --display-logfile || rkhunter_rc=$?
    [[ "$rkhunter_log" -nt "$run_start" ]] && log_is_fresh=1
    rm -f "$run_start"
    ### Exit code 1 also covers config errors and bad flags: it is a scan result only if this run's log has warnings and no error
    if (( rkhunter_rc == 1 && log_is_fresh )) \
        && grep -Eq '^\[[0-9:]+\] +Warning:' "$rkhunter_log" && ! grep -Eq '^\[[0-9:]+\] +(Error|Invalid)' "$rkhunter_log"; then
        echo "WARN: rkhunter reported warnings, see $rkhunter_log" >&2
    elif (( rkhunter_rc != 0 )); then
        return "$rkhunter_rc"
    fi
}

remind_previous_ssh_ports() {
    local port
    for port in "${PREVIOUS_SSH_PORTS[@]}"; do
        echo "NOTE: sshd still listens on port $port and ufw still allows it. Test a login on port $SSH_PORT from another terminal before closing this session."
        echo "      Then close port $port: sed -i '/^Port $port\$/d' /etc/ssh/sshd_config.d/00-hardening.conf && systemctl reload ssh && ufw delete allow $port/tcp"
    done
}

main() {
    check_debian_version
    check_admin_email
    resolve_admin_ip
    check_ssh_port
    check_previous_ssh_ports
    harden_sudo
    generate_gpg_key
    harden_ssh
    configure_ntp
    harden_proc
    configure_password_policy
    install_web_stack
    configure_firewall
    configure_psad
    configure_fail2ban
    install_lynis
    configure_postfix
    configure_login_policy
    cleanup_packages
    configure_banners
    configure_monitoring
    install_aide
    install_rkhunter
    remind_previous_ssh_ports
}

main "$@"
