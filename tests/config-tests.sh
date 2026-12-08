#!/bin/bash
# Checks the shipped config files against the real daemons (sshd, fail2ban).
# It installs packages and writes to /etc, so it only runs in a throwaway container:
#   docker run --rm -v "$PWD":/repo:ro debian:13 bash /repo/tests/config-tests.sh
set -euo pipefail

if [[ ! -f /.dockerenv ]]; then
    echo "ERROR: not in a container. This script overwrites /etc/ssh and /etc/fail2ban files." >&2
    exit 1
fi

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
failures=0

check() {
    local label="$1"
    shift
    if "$@"; then
        echo "ok   $label"
    else
        echo "FAIL $label"
        failures=$((failures + 1))
    fi
}

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq fail2ban openssh-server rsyslog > /dev/null

### sshd: the drop-in is read on top of the stock sshd_config, as security.sh installs it
install -m 644 "$repo/sshd_config" /etc/ssh/sshd_config.d/00-hardening.conf
# Created by the service at boot, and sshd -T refuses to run without it
mkdir -p /run/sshd
effective_sshd=$(sshd -T)

sshd_has() {
    grep -qix "$1" <<< "$effective_sshd"
}

check "sshd: port 666" sshd_has "port 666"
check "sshd: password login is off" sshd_has "passwordauthentication no"
# sshd -T prints prohibit-password under its old name
check "sshd: root logs in with a key only" sshd_has "permitrootlogin without-password"

### fail2ban: same files and places as configure_fail2ban in security.sh
cp "$repo/jail.local" /etc/fail2ban/
cp "$repo/scan-mysql.conf" "$repo/phpmyadmin.conf" /etc/fail2ban/filter.d/
cp "$repo/scan.conf" /etc/fail2ban/action.d/
install -m 755 "$repo/banaction.sh" "$repo/unbanaction.sh" /etc/fail2ban/action.d/
# fail2ban rejects a jail whose log file is missing; on a server apache, postfix and rsyslog create them
mkdir -p /var/log/apache2
touch /var/log/auth.log /var/log/syslog /var/log/mail.log /var/log/fail2ban.log \
    /var/log/apache2/error.log /var/log/apache2/access.log

check "fail2ban: the configuration loads" fail2ban-client -t
# A broken configuration is already reported by the check above
jails=$(fail2ban-client -d || true)

jail_is_loaded() {
    grep -q "^\['add', '$1'," <<< "$jails"
}

sshd_jail_watches_sshd_port() {
    local sshd_port
    sshd_port=$(awk '$1 == "port" { print $2 }' <<< "$effective_sshd")
    grep "'sshd'" <<< "$jails" | grep -q "'port', '$sshd_port'"
}

for jail in sshd phpmyadmin scan recidive; do
    check "fail2ban: jail $jail is loaded" jail_is_loaded "$jail"
done
check "fail2ban: the sshd jail bans on the port sshd listens on" sshd_jail_watches_sshd_port

### Custom filters, one log line at a time
filter_result() {
    # Prints "matched" or "missed" for one log line
    local filter="$1" line="$2"
    if fail2ban-regex "$line" "/etc/fail2ban/filter.d/$filter.conf" | grep -q '^Lines: 1 lines, 0 ignored, 1 matched, 0 missed'; then
        echo matched
    else
        echo missed
    fi
}

expect_filter() {
    local want="$1" filter="$2" line="$3"
    check "filter $filter: $want  $line" test "$(filter_result "$filter" "$line")" = "$want"
}

syslog="Dec  8 10:00:00 host"
packet="$syslog kernel: [IPTABLES] IN=eth0 OUT= SRC=203.0.113.9 DST=192.0.2.1 LEN=60 PROTO=TCP SPT=40000"

expect_filter matched phpmyadmin "$syslog phpMyAdmin[123]: user denied: root (mysql-denied) from 203.0.113.9"
expect_filter missed  phpmyadmin "$syslog phpMyAdmin[123]: user authenticated: root from 203.0.113.9"
expect_filter missed  phpmyadmin "$syslog sshd[123]: user denied: root (mysql-denied) from 203.0.113.9"

expect_filter matched scan-mysql "$packet DPT=3306 SYN"
expect_filter matched scan-mysql "$packet DPT=23 SYN"
expect_filter matched scan-mysql "$packet DPT=25 SYN"
expect_filter matched scan-mysql "$packet DPT=6783 SYN"
expect_filter missed  scan-mysql "$packet DPT=443 SYN"
# 2300 starts with a watched port number
expect_filter missed  scan-mysql "$packet DPT=2300 SYN"
expect_filter missed  scan-mysql "$syslog kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9 DST=192.0.2.1 PROTO=TCP SPT=40000 DPT=3306 SYN"

if [[ "$failures" -gt 0 ]]; then
    echo "$failures check(s) failed"
    exit 1
fi
echo "all checks passed"
