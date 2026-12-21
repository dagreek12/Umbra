#!/usr/bin/env bash
# HTTPS in front of a node's public API, with Apache (for a server that already runs Apache,
# where Caddy cannot also have port 443). The website's explorer, traffic map and cover meter
# read from it.
#
#   sudo bash deploy/apache/setup-apache-api.sh api.yourdomain.org you@yourdomain.org [8080]
#
# Before: point the DNS name at this server, and start the node with
#   --api-port 8080 --api-host 127.0.0.1
# After: set API_URL near the bottom of the website's index.html to https://api.yourdomain.org
#
# Use a name of its own for the API, not a webhost's disguised domain: an /api that answers
# with blocks would tell anyone who looks that the server runs Umbra.
set -euo pipefail

DOMAIN="${1:-}"
EMAIL="${2:-}"
PORT="${3:-8080}"
if [[ -z "$DOMAIN" || -z "$EMAIL" ]]; then
  echo "usage: sudo bash $0 <api domain> <email for Let's Encrypt> [api port, default 8080]"
  exit 1
fi
[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 1; }
[[ "$DOMAIN" =~ ^[A-Za-z0-9.-]+$ ]] || { echo "not a domain name: $DOMAIN"; exit 1; }
[[ "$PORT" =~ ^[0-9]+$ && "$PORT" -ge 1024 && "$PORT" -le 65535 ]] || { echo "port must be 1024-65535"; exit 1; }

if ! command -v apache2 >/dev/null || ! command -v certbot >/dev/null; then apt-get update -q; fi
command -v apache2 >/dev/null || apt-get install -y -q apache2
command -v certbot >/dev/null || apt-get install -y -q certbot python3-certbot-apache

a2enmod proxy proxy_http headers >/dev/null

cat > "/etc/apache2/sites-available/umbra-api-$DOMAIN.conf" <<CONF
<VirtualHost *:80>
    ServerName $DOMAIN
    ProxyPreserveHost On
    ProxyRequests Off
    # only the API's paths; anything else is not passed to the node
    ProxyPass        /api/ http://127.0.0.1:$PORT/api/
    ProxyPassReverse /api/ http://127.0.0.1:$PORT/api/
    # (the node itself sends Access-Control-Allow-Origin: a second copy from Apache makes
    # browsers refuse every answer, so none is added here)
</VirtualHost>
CONF
a2ensite "umbra-api-$DOMAIN" >/dev/null
apache2ctl configtest
systemctl reload apache2

command -v ufw >/dev/null && { ufw allow 80/tcp >/dev/null; ufw allow 443/tcp >/dev/null; } || true
if ! certbot --apache --non-interactive --agree-tos -m "$EMAIL" -d "$DOMAIN" --redirect; then
  echo "certbot could not get a certificate for $DOMAIN. Check that its DNS A record points at this server"
  echo "and that ports 80 and 443 are open in your provider's firewall too, then run this script again."
  exit 1
fi

echo
echo "Done. Check it:  curl -s https://$DOMAIN/api/status | head -c 300"
echo "If that says 503 or 'Service Unavailable', the node is not serving its API: start it with"
echo "  --api-port $PORT --api-host 127.0.0.1"
echo "Then set in the website's index.html:  const API_URL = ... || 'https://$DOMAIN'"
