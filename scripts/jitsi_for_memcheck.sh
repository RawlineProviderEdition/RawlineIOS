#!/usr/bin/env bash
# A Jitsi of our own at https://203.0.113.1:8443 for the memory check of olcRTC (go/memcheck): its rooms are then
# nobody's. Leaves the certificates to trust, with the system's, in <out>/jitsi-ca.pem.
set -euo pipefail
OUT=$(cd "${1:?output folder}" && pwd)
AT=203.0.113.1
WORK=$(mktemp -d "${RUNNER_TEMP:-/tmp}/jitsi.XXXXXX")
git init -q "$WORK"
git -C "$WORK" fetch -q --depth=1 https://github.com/jitsi/docker-jitsi-meet.git 3735b8b77b18a939775a33925997a5c61e9e092c # stable-11653
git -C "$WORK" checkout -q --detach FETCH_HEAD
cd "$WORK"
sed "s|^CONFIG=.*|CONFIG=$WORK/config|" env.example > .env
printf 'PUBLIC_URL=https://%s:8443\nJVB_ADVERTISE_IPS=%s\nJVB_DISABLE_STUN=1\nJITSI_IMAGE_VERSION=stable-11653\n' "$AT" "$AT" >> .env
bash gen-passwords.sh
mkdir -p config/{web/custom-ca,jicofo/custom-ca,jvb/custom-ca,prosody/config,prosody/custom-ca,storage/web/keys,storage/prosody,storage/transcripts,tmp/web-load-test}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=memcheck" -addext "subjectAltName=IP:$AT" \
  -keyout config/storage/web/keys/cert.key -out config/storage/web/keys/cert.crt 2>/dev/null
chmod -R a+rwX config # the containers have users of their own
cat /etc/ssl/certs/ca-certificates.crt config/storage/web/keys/cert.crt > "$OUT/jitsi-ca.pem"
docker compose up -d --quiet-pull
for _ in $(seq 60); do
  if curl -fsS --cacert "$OUT/jitsi-ca.pem" "https://$AT:8443/config.js" 2>/dev/null | grep -q "hosts.domain"; then
    sleep 5 # the bridge joins its room after the web server is up
    exit 0
  fi
  sleep 2
done
docker compose ps -a
docker compose logs --tail 40
exit 1
