#!/bin/sh
set -eu
umask 077
cd /run/mihomo
boot_id=$(tr -d '-' </proc/sys/kernel/random/uuid)
rm -f -- ./*.sock ./boot
cat > /tmp/config.yaml <<EOF
external-controller-unix: /run/mihomo/$boot_id.sock
mode: rule
log-level: silent
proxies:
  - name: farm-boot-$boot_id
    type: reject
rules: ["MATCH,REJECT"]
EOF
printf '%s\n' "$boot_id" > boot.tmp
mv -f boot.tmp boot
exec /mihomo -d /tmp -f /tmp/config.yaml
