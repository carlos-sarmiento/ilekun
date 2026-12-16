# Quick start

Run Ilekun on your machine with Docker Compose, put one small MCP server
behind it, and call that server through Ilekun with `curl`. It takes a few
minutes and needs only Docker with Compose v2 and `curl`.

This runs Ilekun **without Nebartva**, in bearer-only mode: token principals
can use `open` servers. Granted servers, Nebartva-aware servers, agent
identities and the management tools need Nebartva; see
[Adding Nebartva later](#adding-nebartva-later).

## What runs

| Service     | What it is                                                                                         |
| ----------- | -------------------------------------------------------------------------------------------------- |
| `ilekun`    | Ilekun, built from this repository, with [`config.yaml`](config.yaml).                             |
| `hello`     | A tiny open MCP server ([`hello/`](hello/)) with one tool, `greet`.                                |
| `dev-proxy` | **Development only.** A Caddy reverse proxy that signs every browser in as a fixed operator.       |

```mermaid
flowchart LR
  you["You: browser or curl"] -->|"localhost:8080"| proxy["dev-proxy (DEV ONLY)"]
  proxy -->|"/mcp, /healthz: bearer token passes through"| ilekun["Ilekun :8690"]
  proxy -->|"UI: fixed X-Auth-* operator identity"| ilekun
  ilekun -->|"http://127.0.0.1:9000/mcp"| hello["hello MCP server"]
```

> [!WARNING]
> `dev-proxy` stands in for a real forward-auth reverse proxy, but it
> authenticates nobody: anyone who can reach port 8080 is an Ilekun
> operator. It is published on `127.0.0.1` only. Never expose it, and never
> use [`Caddyfile`](Caddyfile) outside this example.

In production, a reverse proxy runs forward authentication (an OIDC login)
for the UI, strips client-sent `X-Auth-*` headers on every route, and is the
only peer listed in `browser.trusted_proxy_ips`. See
[the operations guide](../../docs/operations.md#reverse-proxy).

## 1. Start it

From this directory:

```sh
docker compose up -d --build
docker compose logs ilekun
```

The log ends with `Nebartva is not configured: token principals only …` and
`listening`. Check it through the proxy:

```sh
curl -s http://localhost:8080/healthz
# {"status":"ok"}
```

The containers run as uid:gid `20000:20000` by default. Any uid:gid works;
set `QUICKSTART_USER`, for example `QUICKSTART_USER=$(id -u):$(id -g)`.
The two files the containers mount (`config.yaml` and `Caddyfile`) must be
readable by that user.

## 2. Add the server, a token principal and an assignment

Use the operator UI at <http://localhost:8080/>:

1. **Servers → Add server.** Alias `hello`, a display name and description,
   kind **open**, transport **HTTP**, URL `http://127.0.0.1:9000/mcp`. Save.
   The server turns `healthy` with one tool. (Plain `http` is accepted only
   for loopback hosts; `hello` shares Ilekun's network namespace, so it is
   on `127.0.0.1` from Ilekun's point of view.)
2. **Principals.** Enter the name `laptop` and choose
   **Create and show token**. Copy the `ilk_…` token; it is shown once.
3. **Assignments.** Tick the `hello` row in the `ilekun.laptop` column.

Or do the same with `curl`, the way the UI's forms do. Writes need the UI's
CSRF token and an `Origin` header equal to `server.public_origin`:

```sh
B=http://localhost:8080
O='Origin: http://localhost:8080'
CSRF=$(curl -s $B/servers | sed -n 's/.*name="csrf-token" content="\([^"]*\)".*/\1/p')

curl -s -o /dev/null -w '%{http_code}\n' -H "$O" -X POST $B/servers \
  --data-urlencode csrf="$CSRF" -d alias=hello -d display_name=Hello \
  -d 'description=Example greeting server.' -d kind=open -d transport=http \
  --data-urlencode url=http://127.0.0.1:9000/mcp \
  -d generation=auto -d isolation=shared -d enabled=on
# 303

ILEKUN_TOKEN=$(curl -s -H "$O" -X POST $B/principals \
  --data-urlencode csrf="$CSRF" -d name=laptop \
  | grep -o 'ilk_[A-Za-z0-9_-]*' | head -1)

curl -s -H "$O" -H "X-Ilekun-CSRF: $CSRF" -H 'Content-Type: application/json' \
  -X POST $B/api/assignments \
  -d '{"principal":"ilekun.laptop","server":"hello","assigned":true}'
# {"assigned":true,"principal":"ilekun.laptop","server":"hello"}
```

## 3. Call it over MCP

This uses the 2025-11-25 Streamable HTTP transport, which most clients speak
today: `initialize` opens a session, and every later request carries its
`Mcp-Session-Id`.

```sh
H=(-H "Authorization: Bearer $ILEKUN_TOKEN" -H 'Content-Type: application/json'
   -H 'Accept: application/json, text/event-stream')

SID=$(curl -s -D - -o /dev/null "${H[@]}" $B/mcp -d '{"jsonrpc":"2.0","id":1,
  "method":"initialize","params":{"protocolVersion":"2025-11-25",
  "capabilities":{},"clientInfo":{"name":"curl","version":"1"}}}' \
  | sed -n 's/^[Mm]cp-[Ss]ession-[Ii]d: *//p' | tr -d '\r')

curl -s "${H[@]}" -H "Mcp-Session-Id: $SID" $B/mcp \
  -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'

curl -s "${H[@]}" -H "Mcp-Session-Id: $SID" $B/mcp \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
# … "name":"hello__greet" …

curl -s "${H[@]}" -H "Mcp-Session-Id: $SID" $B/mcp \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call",
       "params":{"name":"hello__greet","arguments":{"name":"Ada"}}}'
# {"jsonrpc":"2.0","id":3,"result":{"content":[{"text":"Hello, Ada!","type":"text"}]}}
```

The tool is `hello__greet`: Ilekun prefixes every name with the server's
alias. Unassign the server on the **Assignments** page and `tools/list`
comes back without it; the **Activity** page shows each call.

To point a real client at it instead, use `http://localhost:8080/mcp` with
the bearer token, for example:

```sh
claude mcp add --transport http ilekun http://localhost:8080/mcp \
  --header "Authorization: Bearer $ILEKUN_TOKEN"
```

## Stop and clean up

```sh
docker compose down -v
```

`-v` deletes the `ilekun-data` volume: the database and the keys Ilekun
generated on first start.

## Adding Nebartva later

Granted servers, Nebartva-aware servers, agents that authenticate with
signed requests, the `nebartva` grant tools, the management tools and
temporary access all need a Nebartva authority. Nebartva has its own quick
start at
[github.com/carlos-sarmiento/nebartva](https://github.com/carlos-sarmiento/nebartva)
(`examples/quickstart/`). Once it runs, register Ilekun there as service
`ilekun` with its signing public key (printed at Ilekun's startup and shown on
the Status page) and add a `nebartva` section to `config.yaml`; the fields
are in [the operations guide](../../docs/operations.md#configuration).
