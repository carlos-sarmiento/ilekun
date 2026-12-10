#!/usr/bin/env bash
# Validate that the Ilekun image runs as an arbitrary, non-zero uid:gid with
# a read-only root filesystem, as deployed.
#
# It runs the image as a random uid:gid with a tmpfs /tmp, a data volume
# and a mounted config, then checks: process identity, /healthz, no
# permission errors in the logs, generated key files and database in the
# data volume, the operator boundary, and that node/npx/python3/uv/uvx run
# and can write their caches.
#
# Config copy and HTTP probes use Docker's API/container network so this also
# works when the CI Docker daemon does not share the runner's /tmp or loopback.
# Usage: IMAGE=ilekun:validate [BUILD=1] scripts/validate-arbitrary-uid.sh
# Local images are for validation only; never push them.
set -euo pipefail

IMAGE="${IMAGE:-ilekun:validate}"
NAME="ilekun-arbuid-$$"
VOL="${NAME}-data"
CONFIG_VOL="${NAME}-config"
CONFIG_COPY="${NAME}-config-copy"
WORK="$(mktemp -d)"

if [[ "${BUILD:-0}" == "1" ]]; then
  docker build -t "$IMAGE" "$(dirname "$0")/.."
fi

U=$(((RANDOM % 40000) + 20000))
G=$(((RANDOM % 40000) + 20000))
echo "== validating $IMAGE as ${U}:${G} with a read-only root =="

cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  docker rm -f "$CONFIG_COPY" >/dev/null 2>&1 || true
  docker volume rm "$VOL" >/dev/null 2>&1 || true
  docker volume rm "$CONFIG_VOL" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

cat >"$WORK/config.yaml" <<EOF
server:
  bind: 0.0.0.0:8690
  public_origin: http://127.0.0.1:8690
  data_dir: /var/lib/ilekun
browser:
  host: 127.0.0.1:8690
  issuer: https://id.example.com
  trusted_proxy_ips: [192.0.2.1]
  allowed_groups: [admins]
EOF
chmod 0644 "$WORK/config.yaml"

# A host bind would resolve on the daemon, where this runner's tempfile may
# not exist. Copy the ordinary readable config into a daemon-managed volume,
# then mount that volume read-only in the actual arbitrary-uid application.
docker create --name "$CONFIG_COPY" --entrypoint /bin/true \
  -v "${CONFIG_VOL}:/config" "$IMAGE" >/dev/null
docker cp "$WORK/config.yaml" "$CONFIG_COPY:/config/config.yaml"
docker rm "$CONFIG_COPY" >/dev/null

docker run -d --name "$NAME" --user "${U}:${G}" --read-only \
  --tmpfs /tmp:rw,mode=1777 \
  -v "${VOL}:/var/lib/ilekun" \
  -v "${CONFIG_VOL}:/run/ilekun:ro" "$IMAGE" >/dev/null

http_probe() {
  docker exec "$NAME" node -e '
    const [mode, path, method = "GET"] = process.argv.slice(1);
    fetch("http://127.0.0.1:8690" + path, {
      method,
      signal: AbortSignal.timeout(3000),
      // Spoofed gateway identity from a peer that is not the trusted proxy.
      headers: {
        "X-Auth-Kind": "human", "X-Auth-Issuer": "https://id.example.com",
        "X-Auth-Subject": "operator", "X-Auth-Session": "session",
        "X-Auth-Groups": "admins", "Content-Type": "application/json",
      },
      body: method === "POST" ? "{}" : undefined,
    }).then(async response => {
      if (mode === "status") process.stdout.write(String(response.status));
      else {
        if (!response.ok) process.exitCode = 1;
        process.stdout.write(await response.text());
      }
    }).catch(() => process.exit(1));
  ' "$@"
}

fail() {
  echo "FAIL: $1" >&2
  echo "--- last logs ---" >&2
  docker logs --tail 40 "$NAME" >&2 2>&1 || true
  exit 1
}

for _ in $(seq 1 40); do
  status="$(docker inspect -f '{{.State.Status}}' "$NAME" 2>/dev/null || echo missing)"
  [[ "$status" == "exited" || "$status" == "restarting" ]] && fail "container $status"
  http_probe body /healthz >/dev/null 2>&1 && break
  sleep 1
done

id_line="$(docker exec "$NAME" id)"
echo "id: $id_line"
grep -q "uid=${U} gid=${G}" <<<"$id_line" || fail "not running as ${U}:${G}"
ps_line="$(docker exec "$NAME" ps -o user,args | grep '[i]lekun -config' || true)"
echo "process: $ps_line"
[[ -n "$ps_line" ]] || fail "ilekun process not found"

body="$(http_probe body /healthz)" || fail "/healthz did not respond"
[[ "$body" == '{"status":"ok"}' ]] || fail "/healthz body: $body"
echo "healthz: $body"

if docker logs "$NAME" 2>&1 | grep -iE 'permission denied|operation not permitted|unable to open|cannot create|read-only file system|EACCES'; then
  fail "permission errors in container logs"
fi
docker logs "$NAME" 2>/dev/null | grep -q 'ilekun signing public key (ed25519, base64url): ' || fail "public key not printed"

files="$(docker exec "$NAME" stat -c '%a %u %n' /var/lib/ilekun/credentials.key /var/lib/ilekun/signing.key /var/lib/ilekun/ilekun.db)" ||
  fail "data files missing"
echo "$files"
grep -q "^600 ${U} /var/lib/ilekun/credentials.key" <<<"$files" || fail "credentials.key mode/owner"
grep -q "^600 ${U} /var/lib/ilekun/signing.key" <<<"$files" || fail "signing.key mode/owner"

ui="$(http_probe status /servers)"
[[ "$ui" == "401" ]] || fail "UI from an untrusted peer answered $ui, want 401"
# MCP is reachable only through the proxy: this probe's peer is the
# container itself, not 192.0.2.1, so it is refused before authentication.
mcp="$(http_probe status /mcp POST)"
[[ "$mcp" == "403" ]] || fail "MCP from an untrusted peer answered $mcp, want 403"
mcp_body="$(http_probe body /mcp POST || true)"
[[ "$mcp_body" == '{"error":"proxy_required"}' ]] || fail "MCP from an untrusted peer: $mcp_body"
echo "ui from untrusted peer: $ui; POST /mcp from untrusted peer: $mcp $mcp_body"

# stdio runtimes with the caches Ilekun gives its children.
docker exec \
  -e HOME=/var/lib/ilekun/cache/home \
  -e npm_config_cache=/var/lib/ilekun/cache/npm \
  -e UV_CACHE_DIR=/var/lib/ilekun/cache/uv \
  -e XDG_CACHE_HOME=/var/lib/ilekun/cache/xdg \
  "$NAME" sh -euc '
    echo "node $(node --version), npx $(npx --version), $(python3 --version), $(uv --version), uvx $(uvx --version | cut -d" " -f2)"
    npm cache verify >/dev/null
    uv venv -q /tmp/probe-venv
    /tmp/probe-venv/bin/python -c "print(\"venv ok\")"
    test -d /var/lib/ilekun/cache/npm/_cacache
  ' || fail "stdio runtimes cannot run or write their caches as ${U}:${G}"

docker exec "$NAME" sh -c 'touch /usr/local/bin/probe' 2>/dev/null && fail "root filesystem is writable"

echo "PASS: $IMAGE runs as ${U}:${G} with a read-only root"
