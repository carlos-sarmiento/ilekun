#!/usr/bin/env bash
# Browser tests of the operator UI with Playwright (Chromium).
#
# Runs Ilekun behind proxy.py, which plays the part of the reverse proxy, auth gateway
# and identity provider by setting the verified human headers, and drives every page
# and form.
#
#   e2e/browser/run.sh                       # binary built from this repo
#   ILEKUN_IMAGE=ilekun:local e2e/browser/run.sh
#                                            # an existing local image, as run in production
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
work="$(mktemp -d)"
ilekun_port=18790
proxy_port=18791
web_port=18793    # open HTTP fixture
almanac_port=18794  # Nebartva-aware fixture: 401 without an attestation
locker_port=18795 # Nebartva-aware fixture whose listing needs a grant (403)
sealed_port=18796 # Nebartva-aware fixture that refuses Ilekun's identity (401)
nebartva_port=18797 # fake_nebartva.py: Nebartva's agent list
down_port=18799   # nothing listens here
pids=()
container=""
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  [[ -z "$container" ]] || docker rm -f "$container" >/dev/null 2>&1 || true
  if [[ -n "${KEEP:-}" ]]; then echo "kept $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT

mkdir -p "$work/bin" "$work/data" "$work/shots"
(cd "$repo" && CGO_ENABLED=0 nice -n 19 go build -o "$work/bin/fixture-stdio" ./internal/mcp/internal/fixture/cmd/fixture-stdio)
(cd "$repo" && CGO_ENABLED=0 nice -n 19 go build -o "$work/bin/fixture-http" ./internal/mcp/internal/fixture/cmd/fixture-http)
# Nebartva's agent list, over HTTPS with a throwaway CA Ilekun trusts.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" \
  -keyout "$work/nebartva-key.pem" -out "$work/nebartva-ca.pem" 2>/dev/null
python3 "$here/fake_nebartva.py" "$nebartva_port" "$work/nebartva-ca.pem" "$work/nebartva-key.pem" browser-test-only-service-token-0123456789 &
pids+=($!)
"$work/bin/fixture-http" -addr "127.0.0.1:$web_port" -era legacy -name web 2>"$work/web.log" &
pids+=($!)
"$work/bin/fixture-http" -addr "127.0.0.1:$almanac_port" -era legacy -name almanac -require-header Nebartva-Request 2>"$work/almanac.log" &
pids+=($!)
"$work/bin/fixture-http" -addr "127.0.0.1:$locker_port" -era modern -name locker -require-header Nebartva-Request -list-grant locker.list 2>"$work/locker.log" &
pids+=($!)
"$work/bin/fixture-http" -addr "127.0.0.1:$sealed_port" -era legacy -name sealed -require-header X-Sealed-Key 2>"$work/sealed.log" &
pids+=($!)

cat >"$work/config.yaml" <<YAML
server:
  bind: 127.0.0.1:$ilekun_port
  public_origin: http://127.0.0.1:$proxy_port
  data_dir: /var/lib/ilekun
nebartva:
  # fake_nebartva.py answers only GET /v1/agents, the agents Ilekun shows.
  # Ilekun also signs attestations for token principals and
  # ilekun.gateway toward the Nebartva-aware fixtures; nothing else reaches
  # a Nebartva.
  authority_url: https://127.0.0.1:$nebartva_port
  ca_file: /run/ilekun/nebartva-ca.pem
  service_token: browser-test-only-service-token-0123456789
  validation_token: browser-test-only-callback-token-0123456789
browser:
  host: 127.0.0.1:$proxy_port
  issuer: https://id.example.test
  trusted_proxy_ips: [127.0.0.1]
  allowed_groups: [admins]
YAML

if [[ -n "${ILEKUN_IMAGE:-}" ]]; then
  fixture=/opt/fixture/fixture-stdio
  container="ilekun-browser-$$"
  docker run -d --name "$container" --network host --read-only --tmpfs /tmp \
    --user "$(id -u):$(id -g)" \
    -v "$work/data:/var/lib/ilekun" -v "$work/config.yaml:/run/ilekun/config.yaml:ro" -v "$work/nebartva-ca.pem:/run/ilekun/nebartva-ca.pem:ro" \
    -v "$work/bin:/opt/fixture:ro" "$ILEKUN_IMAGE" >/dev/null
else
  fixture="$work/bin/fixture-stdio"
  (cd "$repo" && CGO_ENABLED=0 nice -n 19 go build -o "$work/bin/ilekun" ./cmd/ilekun)
  sed -e "s#/var/lib/ilekun#$work/data#" -e "s#/run/ilekun/nebartva-ca.pem#$work/nebartva-ca.pem#" "$work/config.yaml" >"$work/config.local.yaml"
  "$work/bin/ilekun" -config "$work/config.local.yaml" >"$work/ilekun.log" 2>&1 &
  pids+=($!)
fi
python3 "$here/proxy.py" "$proxy_port" "$ilekun_port" https://id.example.test "Browser Operator" &
pids+=($!)

for _ in $(seq 1 50); do
  curl -fsS "http://127.0.0.1:$ilekun_port/healthz" >/dev/null 2>&1 && break
  sleep 0.2
done

BASE_URL="http://127.0.0.1:$proxy_port" FIXTURE_STDIO="$fixture" \
  MCP_URL="http://127.0.0.1:$ilekun_port/mcp" WEB_URL="http://127.0.0.1:$web_port/mcp" \
  ALMANAC_URL="http://127.0.0.1:$almanac_port/mcp" DOWN_URL="http://127.0.0.1:$down_port/mcp" \
  LOCKER_URL="http://127.0.0.1:$locker_port/mcp" SEALED_URL="http://127.0.0.1:$sealed_port/mcp" \
  SCREENSHOT_DIR="${SCREENSHOT_DIR:-$work/shots}" \
  nice -n 19 uv run -q --no-project --with playwright --with pytest \
  pytest -q -x -p no:cacheprovider "$here/test_ui.py" "$@" || {
  status=$?
  echo "--- ilekun log (tail)"
  if [[ -n "$container" ]]; then docker logs --tail 80 "$container" 2>&1; else tail -n 80 "$work/ilekun.log"; fi
  exit "$status"
}
