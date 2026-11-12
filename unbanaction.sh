#!/bin/bash
set -euo pipefail
if iptables -C "$2" -s "$1" -j REJECT 2>/dev/null; then
    iptables -D "$2" -s "$1" -j REJECT
fi
