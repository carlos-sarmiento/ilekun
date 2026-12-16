# Operating Ilekun

How to configure, run and use Ilekun. The behavior behind each piece is in
[design.md](design.md). To try it locally first, follow
[the quick start](../examples/quickstart/README.md).

## Configuration

Ilekun reads one YAML file, `-config <path>` (default
`/run/ilekun/config.yaml`). Decoding is strict: unknown fields, several
documents or a file over 1 MiB are rejected, and every problem is reported at
once. Secret values are never printed or logged.
[`contracts/ilekun-config.example.yaml`](../contracts/ilekun-config.example.yaml)
lists every field.

| Field                       | Required         | Default            | Meaning                                                                   |
| --------------------------- | ---------------- | ------------------ | ------------------------------------------------------------------------- |
| `server.bind`               | no               | `0.0.0.0:8690`     | Listen address.                                                           |
| `server.public_origin`      | yes              |                    | Public origin (scheme and host); HTTPS except loopback; no path.          |
| `server.data_dir`           | yes              |                    | Absolute path for the database, keys and stdio state.                     |
| `server.cache_dir`          | no               | `<data_dir>/cache` | HOME and npm/uv caches for stdio children.                                |
| `nebartva.authority_url`    | with the section |                    | Nebartva authority and service API.                                       |
| `nebartva.service_id`       | no               | `ilekun`           | Ilekun's service ID in Nebartva.                                          |
| `nebartva.service_token`    | no               |                    | Without it, granted servers deny and relays fail.                         |
| `nebartva.validation_token` | no               |                    | Authenticates the Nebartva callbacks; needs `service_token`.              |
| `nebartva.issuer_id`        | no               | `ilekun`           | Principal issuer ID.                                                      |
| `nebartva.signer_id`        | no               | `ilekun`           | Request signer ID.                                                        |
| `nebartva.relay_id`         | no               | `ilekun`           | Relay ID.                                                                 |
| `nebartva.agent_id_prefix`  | no               | `ilekun.`          | Prefix of token principal IDs; must end in `.`.                           |
| `nebartva.ca_file`          | no               |                    | PEM bundle added to the pinned authority roots, for every authority call. |
| `browser.host`              | yes              |                    | `public_origin`'s host; the request `Host` is not checked.                |
| `browser.issuer`            | yes              |                    | OIDC issuer compared exactly with `X-Auth-Issuer`.                        |
| `browser.trusted_proxy_ips` | yes              |                    | Proxy socket peers allowed to send `X-Auth-*` and to reach `/mcp`.        |
| `browser.allowed_groups`    | no               | none               | Groups allowed to use the UI; empty or missing admits nobody.             |

### Without Nebartva

Without a `nebartva` section, Ilekun runs bearer-only and logs a warning at
startup. Token principals created in the UI can use the `open` servers they
are assigned. Agent attestations are rejected, and everything that needs a
grant decision or an attestation fails closed: `granted` and `nebartva`
servers, every management tool (reads included) and temporary access. The
built-in `nebartva` grant tools are not offered, and agents can't be
listed, so only token principals appear in the UI. The UI itself works in
full: installing servers, credentials, principals, profiles and assignments.

Ilekun still creates its signing key on first start (see
[Data directory](#data-directory)); it is unused until Nebartva is
configured.

## Data directory

| Path              | Contents                                                                                     |
| ----------------- | -------------------------------------------------------------------------------------------- |
| `credentials.key` | 32 random bytes. HKDF subkeys encrypt credentials, seal MCP request state and sign CSRF.     |
| `signing.key`     | Ed25519 seed: Ilekun's Nebartva issuer, signer and relay key.                                |
| `ilekun.db`       | SQLite (WAL): servers, encrypted credentials, principals, tokens, sessions, tasks, activity. |
| `stdio/<alias>/…` | Working directories of stdio servers.                                                        |
| `cache/`          | HOME, npm and uv caches for stdio children.                                                  |

Both key files are created on first start with mode 0600. Ilekun refuses to
start when either is a symlink, is not a regular file, is readable or writable
by group or others, or has the wrong size. Back up the whole directory, keys
included: without `credentials.key` the stored credentials can't be
decrypted.

The signing public key is printed at startup and shown on the Status page, in
base64url, for Nebartva's configuration:

```text
ilekun signing public key (ed25519, base64url): <key>
```

Activity rows are pruned after 30 days, legacy sessions after 30 days idle,
and task mappings when they expire.

## Routes

| Route                                    | Who                   | Notes                                                      |
| ---------------------------------------- | --------------------- | ---------------------------------------------------------- |
| `/mcp`                                   | agents, token clients | MCP engine; request bodies up to 16 MiB.                   |
| `/mcp/p/<profile>`                       | agents, token clients | The same engine with a profile's catalog.                  |
| `POST /.well-known/nebartva/validate`    | Nebartva              | Validation callback; 503 until Nebartva is wired in.       |
| `POST /.well-known/nebartva/revocations` | Nebartva              | Revocation push, body up to 16 KiB; 204, otherwise unused. |
| `GET /healthz`                           | anyone                | `{"status":"ok"}`.                                         |
| everything else                          | operator via gateway  | UI and `/api/`; exact paths, so `/mcpx` is UI.             |

The two Nebartva callbacks require `Authorization: Bearer` with
`nebartva.validation_token` and answer 401 otherwise.

## Reverse proxy

Ilekun is built to sit behind a reverse proxy that runs forward
authentication for the operator UI. The proxy must:

- send only `/mcp`, the prefix `/mcp/p/`, `/healthz` and the two exact
  callback paths past forward authentication; no other `/.well-known/`
  path, and nothing else;
- on every route, remove any `X-Auth-*` header the client sent before
  setting its own, so a client can never supply an operator identity;
- for the UI, set the signed-in human's identity: `X-Auth-Kind: human`,
  `X-Auth-Issuer`, `X-Auth-Subject`, `X-Auth-Session`, one
  `X-Auth-Groups` header (comma-separated) and optionally a URL-encoded
  `X-Auth-Name`;
- connect to Ilekun from an address listed exactly in
  `browser.trusted_proxy_ips`.

The UI answers 401 unless the request comes from a socket peer in
`browser.trusted_proxy_ips` (any `Host`), with the gateway's verified
human identity (`X-Auth-Kind: human`, `X-Auth-Issuer` equal to
`browser.issuer`, one `X-Auth-Subject` and `X-Auth-Session`, no
`Authorization`, `Agent-Session` or `Nebartva-Request`) and exactly one
well-formed `X-Auth-Groups` header. A verified human whose groups include none
of `browser.allowed_groups` gets 403; an empty or missing list admits nobody.
Writes also need an `Origin` equal to `server.public_origin`, no cross-site
Fetch Metadata, and the CSRF token bound to the origin, issuer, subject and
`X-Auth-Session`. Operator actions are logged as `human:<subject>` with the
decoded `X-Auth-Name`. UI responses carry `Cache-Control: no-store`.

`/mcp` and `/mcp/p/<profile>` are reachable only through the proxy. Before
the engine or Nebartva sees a request, its socket peer must be in
`browser.trusted_proxy_ips` (403 `proxy_required`; `X-Forwarded-For` and
`Forwarded` are ignored, and an IPv4-mapped entry matches its IPv4 peer),
and it may carry no `Origin` or exactly one equal byte for byte to
`server.public_origin` (403 `origin_not_allowed`; a duplicate, a trailing
`/` or `null` is refused). The request `Host` is not checked.

`server.public_origin` must be written the way a browser sends it in
`Origin`: lowercase host, IPv4 in dotted decimal, IPv6 compressed, no
default port, no leading zeros in the port, at most one trailing `/`.
Startup refuses another spelling and names the value to use
(`https://ILEKUN.example.test:443` becomes `https://ilekun.example.test`).
A non-ASCII host must be written in Punycode; Ilekun cannot compute it for
you. `browser.trusted_proxy_ips` entries must be plain addresses: an IPv6
zone ID is refused.

## Container

The `Dockerfile` builds an image with `ilekun`, Node.js with `npx`, and
Python with `uv` and `uvx`, so common stdio servers run. No prebuilt image
is published; build it from source:

```sh
docker build -t ilekun:local .
```

It runs as any uid:gid with a read-only root. Mount:

- a writable volume at `/var/lib/ilekun`;
- a tmpfs at `/tmp`;
- the config at `/run/ilekun/config.yaml`, readable by the container's
  user.

Stdio children inherit only `PATH`, `LANG`, `TMPDIR`, their HOME and cache
variables, and an allowlist (`TZ`, CA bundle, proxy, npm registry and uv
index variables).

The version is the calendar date in `VERSION` (`YYYY.MM.DD`, `.N` for later
releases the same day), reported by `ilekun -version` and in MCP server info.

## Agents come from Nebartva

Ilekun keeps no list of agents. It reads them from Nebartva's
`GET /v1/agents` with its service token whenever a page or tool needs them,
which needs Nebartva's `list_agents` permission for service `ilekun`.
Until it is on, the Principals page shows an error instead of the agents,
and creating a profile for an agent or assigning it a server is refused.
Token principals are not affected.

To give a new agent servers, register it in Nebartva; it appears in Ilekun on
its own. Disabling it in Nebartva keeps its Ilekun profiles and assignments,
and Nebartva refuses its calls. "Remove from Ilekun" (or `delete_principal`)
deletes what Ilekun holds for an agent and leaves Nebartva alone. Agents that
still have Ilekun state but are no longer in Nebartva are listed separately
on the Principals page so you can remove them.

## Creating a token principal

Creating one is a manual operator action; no agent creates one on its own.

1. Open **Principals**, enter a name such as `laptop` (`[a-z0-9-]`, at most
   57 characters so `ilekun.<name>` fits Nebartva's 64-character agent IDs)
   and choose **Create and show token**.
2. Copy the `ilk_…` token. It is shown once; Ilekun keeps only its SHA-256.
3. On **Assignments**, give the principal its servers. With Nebartva
   configured, every principal also has the built-in `nebartva` grant
   tools; their row is locked.

**Rotate** issues a new token and revokes the old one, which also ends its
sessions and starts a new Nebartva session. **Revoke** leaves the principal
without a token. **Disable** blocks the principal until it is enabled again.
All three take effect on the next request.

## Server health

The Servers page shows one health state per server, and each server's page
says why (see the design's health section):

| State         | Meaning                                                                                                   |
| ------------- | --------------------------------------------------------------------------------------------------------- |
| `healthy`     | Ilekun listed the tools (a `nebartva` server as `ilekun.gateway`), or holds a live connection.            |
| `needs grant` | A `nebartva` server verified `ilekun.gateway` but lists its tools only with a grant; its reason is shown. |
| `reachable`   | A `nebartva` server answered without an attestation, and Ilekun couldn't list it as `ilekun.gateway`.     |
| `down`        | No answer, a 5xx, a redirect, no endpoint at the URL (404), or a failed connect or tool listing.          |
| `checking`    | The first check since the server was added, changed or Ilekun started is still running.                   |
| `not checked` | The server is disabled.                                                                                   |

Checks run in the background every 5 minutes for servers without a live
connection (stdio servers that passed: hourly; `nebartva` servers that
answered `ilekun.gateway`: every 30 minutes), and at once with **Check now**
on the server's page. A `nebartva` server's tools come from Ilekun's own
listing, shown as "listed by Ilekun as `ilekun.gateway`"; without one, from
the last principal that listed them through Ilekun, with when and for whom.

A `nebartva` server that `needs grant` should be changed to answer listing
to any verified caller without a grant; its calls still need their grants.
Don't give `ilekun.gateway` a grant instead.

## The gateway identity

`ilekun.gateway` (the agent ID prefix and `gateway`) is Ilekun's own
discovery identity. Ilekun signs for it with its issuer and signer keys,
session `gateway`, runtime `ilekun`, and uses it only to list what
`nebartva` servers offer: the handshakes, `ping` and the list methods. It
refuses to send anything else under it, so it can't call tools, fetch
prompts or read resources. It has no bearer token, isn't a principal in
Ilekun's UI, and can't be assigned; the principal name `gateway` is
reserved.

For listing to work, Nebartva's `ilekun` signer and issuer registrations must
be enabled, and the destination service must be registered and enabled.
There is no signer destination allowlist. A service may still refuse discovery
under its own policy; Ilekun then shows `reachable` with "refused
`ilekun.gateway`" in its health.

To switch the identity off without affecting token principals, disable
`ilekun.gateway` in Nebartva as one issuer principal. Every `nebartva`
server then refuses the identity, and Ilekun falls back to the
unauthenticated reachability check (`reachable` or `down`); principals'
traffic is unaffected.

## Pointing clients at Ilekun

Claude Code, with the token from the Principals page:

```sh
claude mcp add --transport http ilekun https://ilekun.example.test/mcp \
  --header "Authorization: Bearer $ILEKUN_TOKEN"
```

Codex, with the token in `ILEKUN_TOKEN`:

```sh
codex mcp add ilekun --url https://ilekun.example.test/mcp \
  --bearer-token-env-var ILEKUN_TOKEN
```

which writes this to `~/.codex/config.toml`:

```toml
[mcp_servers.ilekun]
url = "https://ilekun.example.test/mcp"
bearer_token_env_var = "ILEKUN_TOKEN"
```

Agent runtimes that hold a Nebartva identity use no token. They sign every
request to `https://ilekun.example.test/mcp` with their local Nebartva
request signer, with service ID `ilekun` and the exact request path. Agent
public keys are registered only in Nebartva. The agent must be registered in
Nebartva to be assigned servers. Ilekun's names already carry the server
alias, so a runtime that prefixes MCP tool names can switch its own prefix
off.

The agent needs no separate Nebartva MCP entry: Ilekun's built-in `nebartva`
server gives every agent and profile `nebartva__list_services`,
`nebartva__request_grant`, `nebartva__grant_status` and
`nebartva__release_grant`. Ilekun relays these calls to Nebartva's authority
with the audience `nebartva`, so Nebartva's configuration must enable
`allow_relay: true` on the `ilekun` request signer. Approvals go to the
approval channel in the agent's session assertion; a headless session (no
channel) can't request grants.

## Profiles for automated sessions

A session started by automation (a scheduled job, a webhook-triggered run)
often uses the same Nebartva identity as the agent's interactive sessions. To
give it a different set of servers, define a **profile** of the agent and
point the automation at the profile's URL instead of `/mcp`:

```text
https://ilekun.example.test/mcp/p/<profile>
```

1. On **Principals → Profiles**, pick the agent (or token principal), enter
   the profile name (`^[a-z0-9][a-z0-9-]{0,31}$`, for example `nightly`)
   and a note, and choose **Add profile**. The profile is listed with its URL
   and a copy button.
2. On **Assignments**, the profile is a column right after its principal's
   ("atlas @ nightly"). Tick its servers. A profile starts empty and
   inherits none of the principal's assignments; the management tools take
   it as `<id>@<profile>` too.
3. Point the automation's MCP configuration at the profile URL.

The client authenticates exactly as on `/mcp`. For an agent the path is part
of the signed request, so keep it in configuration the model can't change. A
profile that isn't defined for the caller is refused with HTTP 404 and a
JSON-RPC error. A legacy session belongs to the path that created it, and
list changes of a profile reach only its own sessions. **Remove** deletes the
profile with its assignments and ends its sessions.

The profile has the `nebartva` grant tools too. An automated run can request
a grant only if its session assertion names an approval channel; otherwise
Nebartva answers `approval_channel_required`. No new identity or grant is
needed solely to select a profile.

A Nebartva-aware upstream must take the caller's identity from Nebartva's
answer (`include_principal`) rather than by decoding the token.

### One upstream connection per profile

A server's **Connections** control decides how many upstream connections
Ilekun keeps for it: **Shared** is one for every principal, **One per
principal** one per principal, and **One per profile** one per
(principal, profile). Only a Nebartva server over HTTP can use the last one,
because it is the profile inside the attestation's signed request target that
tells the upstream which profile a call came from.

Reach for it when the upstream serves a principal's profiles apart, at
`<url>/p/<profile>`. `per_principal` already keeps different principals from
each other, so use `per_profile` only when one principal's profiles must not
share an upstream connection or its tool list.

Switch a server over on **Servers → the server → Connections → One per
profile → Save**, or with the management tool:

```text
update_server {"server": "skills", "isolation": "per_profile"}
```

The upstream has to serve the profile's endpoint. For a server defined as
`https://skills.example.test/mcp`, Ilekun dials:

```text
https://skills.example.test/mcp              a session on /mcp
https://skills.example.test/mcp/p/<profile>  a session on /mcp/p/<profile>
```

The segment goes into the path, so a query in the configured URL survives. A
session on `/mcp` still reaches `<url>` in every isolation mode, so nothing
that talks to the plain endpoint changes. Serve both paths or none: an
upstream with no per-profile tools to offer is better left on
`per_principal`.

What changes once you switch:

- the profile's session and the principal's main one become two upstream
  connections, each with its own tool list, subscriptions and tasks;
- a list change the upstream sends on one of them notifies only that
  catalog's clients, and a resource update reaches only that connection's
  subscribers;
- the attestation binds the profile path, so a client cannot present another
  profile over that connection.

Any change to the server, isolation included, closes its live connections and
the next request opens them against the new URL. Moving a `per_profile`
server to another kind drops it back to `per_principal`, the mode a Nebartva
server already connects with.

## Managing servers

Servers are managed in the operator UI, or by a principal assigned the
`ilekun` management server through its MCP tools. There is no import
command or server file; Ilekun's database is the only record of installed
servers, so back up the [data directory](#data-directory).

In the UI, **Servers → Add server** installs one, and each server's page
edits its definition, sets credentials, enables, disables, checks or removes
it. Stdio servers are installed and redefined only here.

A `granted` server's tool needs an `ilekun.server` grant. By default that is
`read` when the tool's `readOnlyHint` says it's read-only and `write`
otherwise. The server page's **Grants** panel (or `update_server`'s
`tool_grants`) changes this per server: add named grants of the server's
own, set the grant each tool needs (`read`, `write`, a named grant or
`closed`), and choose what tools without an assignment need. Grants don't
overlap: a `write` grant does not cover a `read` tool, and neither covers a
tool assigned a named grant. A `closed` tool is hidden from tool lists and
nobody can call it. An agent asks for a named grant as
`{"server": "<alias>", "access": "<grant>"}`, and the approver sees the
grant's description and the tools it covers.

An upstream URL is not a secret: anyone with `ilekun.read` sees it in full,
query string included. Put upstream secrets in credentials (sent as headers
or stdio environment variables), never in the URL.

Over MCP, every tool needs a grant on Nebartva service `ilekun`, which the
principal requests with `nebartva__request_grant` and an operator approves
in Nebartva:

| Tool                                                 | Grant                   | Payload                                  |
| ---------------------------------------------------- | ----------------------- | ---------------------------------------- |
| `list_*`, `get_server`, `check_server`               | `ilekun.read`           | `{"resource":"ilekun"}`                  |
| `install_server`                                     | `ilekun.server.install` | `{"servers":[{"server":S,"url":U}, …]}`  |
| `update_server`, `remove_server`                     | `ilekun.server.manage`  | `{"servers":[S, …]}`                     |
| `assign_server`, `unassign_server`                   | `ilekun.profile.assign` | `{"identities":[I, …],"servers":[S, …]}` |
| `create_principal`, `create_profile`                 | `ilekun.profile.create` | `{"identities":[I, …]}`                  |
| `rotate_token`, `delete_profile`, `delete_principal` | `ilekun.profile.manage` | `{"identities":[I, …]}`                  |

`S` is a server alias, `U` the exact URL to install at, and `I` an identity:
an agent ID, a token principal (`ilekun.<name>`) or a profile
(`<id>@<profile>`). One grant may list several targets; it covers a call on
any of them, and an assign grant covers every pairing of its identities and
servers. A denied call's error names the capability it needs, with one
target per list. `ilekun.read` may be standing; the change grants last at
most 24 hours. This needs a Nebartva with `allow_target_subset` support; an
older one rejects Ilekun's management checks.

A typical install:

1. Request `ilekun.server.install`
   `{"servers":[{"server":"docs","url":"https://docs.example.test/mcp"}]}`
   and have it approved.
2. `install_server` with `server`, `description`, `kind`, `url` and, if the
   upstream needs a credential, `credential_headers` such as
   `{"token": "Authorization"}` and `credentials` such as
   `{"token": "Bearer …"}`.
3. With an `ilekun.profile.assign` grant, `assign_server` adds it to a
   catalog.

`update_server` changes the definition, turns the server on or off
(`enabled`), sets or clears credentials (`credentials`, a value or `null`
per name) and replaces a granted server's grant policy (`tool_grants`), in
one call and one transaction. The tools install and redefine
HTTP servers only and refuse `transport: stdio`: a stdio server runs inside
Ilekun's container and could read its keys
([stdio-isolation.md](stdio-isolation.md)). On a stdio server,
`update_server` changes only `description`, `allow_temporary_access`,
`enabled`, `credentials` and `tool_grants`. The built-ins `ilekun` and
`nebartva` can't be changed. When `update_server` moves the URL to another
origin (scheme, host or port), the server's stored credentials are deleted
and the result lists those the call didn't set again for the new host. The
UI's edits keep credentials.

Identities are managed the same way: `create_principal` with `kind: token`
creates a token principal and returns its bearer token once (store it at
once; it is never shown again). Agents are not created in Ilekun: Nebartva
registers them, and Ilekun reads them from Nebartva; `create_profile`
creates `<id>@<profile>`; `rotate_token` replaces a token principal's token,
revoking the old one and ending its sessions, and returns the new one once;
`delete_profile` and `delete_principal` delete with every assignment.

Every call, its outcome and every denial appear on the **Activity** page,
like any other tool call.

### Allowing temporary access

Each registration has **Allow temporary access** in its operator form and
`allow_temporary_access` in the management tools. It defaults to `true` for
new registrations and existing registrations upgraded from an older version.
Omitting the field in `update_server` preserves its current value.

Set it to `false` to make a server assignment-only. Ilekun hides it from
`access__list_available_servers`, rejects new temporary-access grant requests
and activation, removes active temporary access, and notifies affected clients
that their tool lists changed. Each operation checks this policy before
forwarding temporary traffic, so a previously approved grant cannot bypass it.
Explicit assignments continue to work.

Temporary access still requires the separate `access` tool set to be assigned
to the caller's catalog. Activations apply agent-wide, including profiles
assigned `access`; other profiles keep their own assignments. Grants must be
nonstanding and last at most 24 hours. This setting grants no downstream
permissions: upstream authentication, authorization and additional grant
requirements still apply.
