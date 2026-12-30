#!/bin/sh
set -eu
umask 077

ip=$(/usr/bin/python3 -c 'import json; print(json.load(open("/etc/vps-stack/config.json"))["public_ip"])')
state=/var/lib/vps-acme-sh
tls=/etc/vps-stack/tls
issued=$state/${ip}_ecc
cert=$issued/fullchain.cer
key=$issued/$ip.key
marker=$state/deployed-fingerprint

if [ -s "$issued/$ip.conf" ] && [ -s "$cert" ]; then
    status=0
    "$state/acme.sh" --renew --home "$state" --ecc -d "$ip" || status=$?
    [ "$status" -eq 0 ] || [ "$status" -eq 2 ] || exit "$status"
else
    "$state/acme.sh" --issue --home "$state" --server letsencrypt \
        --certificate-profile shortlived --alpn --tlsport 8444 \
        --local-address 127.0.0.1 -d "$ip" --keylength ec-384
fi

fingerprint=$(openssl x509 -in "$cert" -noout -fingerprint -sha256)
if [ -f "$marker" ] && [ "$(cat "$marker")" = "$fingerprint" ] \
    && cmp -s "$cert" "$tls/fullchain.pem" && cmp -s "$key" "$tls/key.pem"; then
    exit 0
fi
openssl x509 -in "$cert" -noout -checkend 86400
openssl verify -verify_ip "$ip" -untrusted "$issued/ca.cer" "$issued/$ip.cer"
[ "$(openssl x509 -in "$cert" -noout -pubkey)" = "$(openssl pkey -in "$key" -pubout)" ]
work=$(mktemp -d "$tls/.renew.XXXXXXXX")
trap 'rm -r -- "$work"' EXIT
install -m 0640 -g vps-panel "$key" "$work/key.pem"
install -m 0644 "$cert" "$work/fullchain.pem"
cat "$cert" "$key" > "$work/haproxy.pem"
mkdir "$work/previous"
for name in key.pem fullchain.pem haproxy.pem; do
    if [ -f "$tls/$name" ]; then
        cp -p "$tls/$name" "$work/previous/$name"
    fi
done
mv -f "$work/key.pem" "$tls/key.pem"
mv -f "$work/fullchain.pem" "$tls/fullchain.pem"
mv -f "$work/haproxy.pem" "$tls/haproxy.pem"
if /usr/sbin/haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl reload haproxy.service \
    && systemctl restart vps-proxy.service; then
    printf '%s\n' "$fingerprint" > "$marker"
else
    for name in key.pem fullchain.pem haproxy.pem; do
        if [ -f "$work/previous/$name" ]; then
            mv -f "$work/previous/$name" "$tls/$name"
        fi
    done
    systemctl reload haproxy.service || true
    systemctl restart vps-proxy.service || true
    exit 1
fi
