#!/bin/bash
# Turns this server into a disguised Umbra webhost behind Apache2.
#
#   sudo bash deploy/apache/setup-apache-webhost.sh <domain> <email> [ws-port]
#
# - installs Apache2 + Let's Encrypt (certbot) if missing
# - serves a normal website from /var/www/<domain>  (replace it with real content!)
# - forwards ONLY WebSocket requests on a random secret path to the Umbra node on 127.0.0.1:<ws-port>
# - gets a TLS certificate, so everything is plain HTTPS on port 443
# - prints the flags to add to the node and the address to give wallets
#
# Needs: a DNS A record for <domain> pointing at this server, and ports 80 + 443 open.
set -euo pipefail
DOMAIN="${1:?usage: setup-apache-webhost.sh <domain> <email> [ws-port]}"
EMAIL="${2:?usage: setup-apache-webhost.sh <domain> <email> [ws-port]}"
WSPORT="${3:-7443}"
HERE="$(cd "$(dirname "$0")" && pwd)"
[[ "$DOMAIN" =~ ^[A-Za-z0-9.-]+$ ]] || { echo "bad domain"; exit 1; }
[[ "$WSPORT" =~ ^[0-9]+$ ]] || { echo "bad port"; exit 1; }
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }

export DEBIAN_FRONTEND=noninteractive
# (the package lists are refreshed before either install: Apache may already be there, certbot not)
if ! command -v apache2 >/dev/null || ! command -v certbot >/dev/null; then apt-get update -q; fi
command -v apache2 >/dev/null || apt-get install -y -q apache2
command -v certbot >/dev/null || apt-get install -y -q certbot python3-certbot-apache
# what the node's VPN server needs (the node installs it too where it may)
command -v wg-quick >/dev/null && command -v iptables >/dev/null || { apt-get update -q; NEEDRESTART_SUSPEND=1 apt-get install -y -q wireguard-tools iptables; }
a2enmod -q proxy proxy_http proxy_wstunnel rewrite headers ssl setenvif >/dev/null

STATE=/etc/umbra/apache-$DOMAIN.secret
mkdir -p /etc/umbra
if [ -f "$STATE" ]; then SECRET="$(cat "$STATE")"; else SECRET="assets/$(openssl rand -hex 16)"; echo "$SECRET" > "$STATE"; chmod 600 "$STATE"; fi
WEBROOT=/var/www/$DOMAIN

if [ ! -f "$WEBROOT/index.html" ]; then
  mkdir -p "$WEBROOT"
  cat > "$WEBROOT/index.html" <<HTML
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>$DOMAIN</title><style>body{font:17px/1.6 Georgia,serif;max-width:40em;margin:12vh auto;padding:0 20px;color:#222}h1{font-weight:normal}</style></head>
<body><h1>$DOMAIN</h1><p>This site is being rebuilt. Please check back soon.</p></body></html>
HTML
  echo "Placeholder page written to $WEBROOT/index.html - replace it with a real website so the server looks like one."
fi

sed -e "s#@DOMAIN@#$DOMAIN#g" -e "s#@SECRET@#$SECRET#g" -e "s#@WSPORT@#$WSPORT#g" -e "s#@WEBROOT@#$WEBROOT#g" \
  "$HERE/umbra-site.conf.template" > /etc/apache2/sites-available/$DOMAIN.conf
a2ensite -q "$DOMAIN" >/dev/null
a2dissite -q 000-default >/dev/null 2>&1 || true
apache2ctl configtest
systemctl reload apache2

# open 80 and 443 first: Let's Encrypt checks the domain over port 80
command -v ufw >/dev/null && { ufw allow 80/tcp >/dev/null; ufw allow 443/tcp >/dev/null; } || true

# TLS certificate; certbot copies the site (with the hidden entrance) into the HTTPS config
if ! certbot --apache --non-interactive --agree-tos -m "$EMAIL" -d "$DOMAIN" --redirect; then
  echo "certbot could not get a certificate for $DOMAIN. Check that its DNS A record points at this server"
  echo "and that ports 80 and 443 are open in your provider's firewall too, then run this script again."
  exit 1
fi
# Post-quantum TLS: X25519MLKEM768 is the key exchange current browsers offer first. With
# Apache's OpenSSL 3.5 or newer the outer HTTPS layer then uses it as well (Umbra links are
# already post-quantum inside). Older OpenSSL: Apache keeps the classic exchange.
if openssl version | awk '{split($2,v,"."); exit !((v[1]>3)||(v[1]==3&&v[2]>=5))}'; then
  cat > /etc/apache2/conf-available/umbra-pq-tls.conf <<'CONF'
<IfModule mod_ssl.c>
    SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1:secp384r1
</IfModule>
CONF
  a2enconf -q umbra-pq-tls >/dev/null
  if apache2ctl configtest >/dev/null 2>&1; then systemctl reload apache2; echo "Post-quantum TLS on (X25519MLKEM768 first)."
  else a2disconf -q umbra-pq-tls >/dev/null; echo "Apache's TLS library refused X25519MLKEM768; kept the classic key exchange."; fi
else
  echo "OpenSSL $(openssl version | awk '{print $2}') has no ML-KEM; HTTPS uses the classic key exchange (Umbra's own layer is post-quantum regardless)."
fi

cat <<DONE

Done. https://$DOMAIN now serves a normal website.

1) Add these flags to this server's Umbra node (scripts/node.js or the systemd unit):
     --ws-listen 127.0.0.1:$WSPORT --ws-path /$SECRET --public-url wss://$DOMAIN/$SECRET

2) Give wallets this seed in network.json (it looks like any HTTPS visit to $DOMAIN):
     "seeds": ["wss://$DOMAIN/$SECRET"]

3) Optional, for a webhost that only shows port 443 to the world:
     - drop UDP 51820 from the firewall (VPN traffic now rides inside HTTPS)
     - start the node with --no-listen and have other validators reach it through the wss address

Keep the secret path private-ish: anyone who has it can connect, which is fine
for wallets, but publishing it widely makes the site easier to identify.
DONE
