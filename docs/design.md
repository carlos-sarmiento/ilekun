# Ilekun Design

Ilekun is an MCP gateway. Agents configure one MCP endpoint, Ilekun's, and
see the upstream MCP servers they are assigned. Assignment changes live, and
clients are told when their lists change. Ilekun also brings bearer-token
clients (Claude Code, Codex) into the Nebartva grant system.

How to configure and run it is in [operations.md](operations.md).
Everything that involves Nebartva (agent attestations, grants, relays,
`nebartva` kind servers) needs a Nebartva authority; without one, Ilekun
runs bearer-only (Section 9).

## 1. Principals and inbound authentication

Every inbound request is authenticated before Ilekun reads its JSON body
beyond the size check. There are three kinds of caller. Ilekun has one
identity of its own besides, `ilekun.gateway`, which no caller can use
(Section 1.4).

| Caller               | Credential                                   | Principal ID                      |
| -------------------- | -------------------------------------------- | --------------------------------- |
| Nebartva agent       | `Nebartva-Request` attestation, aud `ilekun` | Nebartva `agent_id`, e.g. `atlas` |
| Token principal      | `Authorization: Bearer ilk_…`                | `ilekun.<name>`                   |
| Operator (human, UI) | Gateway `X-Auth-*` headers from the proxy    | `human:<subject>`                 |

### 1.1 Nebartva agents

An agent runtime signs each HTTP request, including the GET stream, with its
local Nebartva request signer, with service ID `ilekun` and the exact
request path, including profile paths (Section 3.1). There is no signer
method or path list. Ilekun verifies it by calling Nebartva
`POST /v1/request-authenticate` with the observed binding, unless the
request is a call that needs a grant decision from Ilekun itself
(Section 6.2), in which case it calls `POST /v1/request-authorize` instead.
Each call consumes the inbound `jti`, so Ilekun makes exactly one of them per
inbound request.

The verified principal is `(agent_id, runtime_id)`. The session ID inside the
assertion is kept only as Nebartva's session fingerprint context and is never
stored or logged.

### 1.2 Token principals

The operator creates a token principal in the UI with a short name (for
example `laptop`), which becomes Nebartva agent ID `ilekun.laptop`.
Creating it shows the bearer token once: `ilk_` followed by 43 base64url
characters (32 random bytes). Ilekun stores only its SHA-256 and a token ID.

Toward Nebartva, Ilekun signs for the principal with its issuer key:

- `agent_id` is `ilekun.<name>`;
- `session_id` is the token ID, so the session lasts as long as the token;
  rotating the token starts a new session;
- `runtime_id` is `ilekun`;
- approval proofs name the `operator` channel, so approvals appear in the
  Nebartva operator UI.

Grants Ilekun asks for on behalf of a token principal are agent scoped. A
principal can be disabled, and a token revoked, at any time; both take
effect on the next request.

### 1.3 Operators

The web UI and its `/api/` routes are reached only through a reverse proxy
that runs a forward-auth gateway, which signs humans in with an OIDC
provider and forwards their identity in `X-Auth-*` headers. Ilekun has no
operator users of its own: it trusts the gateway's identity headers only
from a socket peer in `browser.trusted_proxy_ips` (the real socket address,
never a forwarded header; the request `Host` is not compared), with
`X-Auth-Kind: human`, `X-Auth-Issuer` equal to `browser.issuer`, and one
`X-Auth-Subject` and `X-Auth-Session`; a request carrying `Authorization`,
`Agent-Session` or `Nebartva-Request` is not a browser identity. It then
admits the human only when the single, well-formed `X-Auth-Groups` header
names a group in `browser.allowed_groups`. Identity failures, including a
missing, repeated or malformed groups header, get 401; a well-formed list
without an allowed group gets 403; an empty or missing allowed list admits
nobody. Operator actions are logged as `human:<subject>` with the decoded
`X-Auth-Name` beside it. Browser writes need an exact `Origin`, no
cross-site Fetch Metadata, and a CSRF token bound to the origin, issuer,
subject and `X-Auth-Session`, so a token from another login session fails.

The proxy must remove any client-sent `X-Auth-*` header before it sets its
own, on every route that reaches Ilekun.

### 1.4 Discovery identity

Ilekun lists what Nebartva-aware servers offer under an identity of its own,
`ilekun.gateway`: the agent ID prefix followed by `gateway`, session ID
`gateway`, runtime `ilekun`. Ilekun signs for it exactly as for a token
principal (Section 1.2), with its issuer and signer keys, but it has no
bearer token and is not a principal in Ilekun's store: it can't be created,
assigned, rotated or disabled in Ilekun's UI, and never appears among
principals or assignments. The name `gateway` is reserved, so no token
principal can take it, and Ilekun refuses a token, a grant validation or an
attestation for a token principal with that ID.

Only discovery leaves Ilekun under this identity. Every request is checked
just before it is signed, which is before any network I/O: it must be a POST
whose body is one JSON-RPC message with one of these methods.

| Methods                                        | Purpose           |
| ---------------------------------------------- | ----------------- |
| `initialize`, `notifications/initialized`      | legacy handshake  |
| `server/discover`                              | modern handshake  |
| `ping`                                         | liveness          |
| `tools/list`, `prompts/list`, `resources/list` | lists, every page |
| `resources/templates/list`, `skills/list`      | lists, every page |

Anything else is refused with an error naming the method: `tools/call`,
`prompts/get`, `resources/read`, `completion/complete`, tasks,
subscriptions, `skills/get`, logging, responses, batches, GET streams and
session `DELETE`s. The attester refuses it a second time, so no code path
can obtain a gateway attestation for more than discovery. The identity is
used only by health checks (Section 5.1), with a one-shot connection of its
own that never joins the pool principals use.

A Nebartva-aware server is expected to answer listing to any verified caller
without a grant, and `ilekun.gateway` holds no grants. The operator can
switch it off in Nebartva as one issuer principal; Ilekun then falls back to
reachability checks.

## 2. Catalog

An installed upstream is a **server**. Operators install, edit or remove
servers in the UI. A principal assigned the management server can do the same
for HTTP servers through its tools, each change with its own grant
(Section 7.1). Stdio servers are set up only in the UI.

| Field           | Meaning                                                            |
| --------------- | ------------------------------------------------------------------ |
| `alias`         | `^[a-z][a-z0-9]{0,15}$`. Prefix for every name the server exposes. |
| `display_name`  | Shown in the UI and management tools.                              |
| `description`   | Required for new servers; shown to callers that discover servers.  |
| `kind`          | `nebartva`, `granted` or `open`.                                   |
| `transport`     | `http` or `stdio`.                                                 |
| `url`           | HTTP only. HTTPS, except a loopback host.                          |
| `command`       | stdio only: argv array. Run without a shell.                       |
| `env`           | stdio only: non-secret environment.                                |
| `credentials`   | Named secrets: HTTP header values or stdio environment variables.  |
| `nebartva`      | `nebartva` kind only: the upstream's Nebartva service ID.          |
| `generation`    | `auto`, `2026-07-28` or `legacy`. `auto` probes (Section 4.7).     |
| `isolation`     | `shared`, `per_principal` or `per_profile`.                        |
| `enabled`       | A disabled server disappears from every catalog.                   |

The three kinds decide authorization (Section 6): an `open` server is
reachable by every principal it is assigned to; a `granted` server also
needs a Nebartva grant that Ilekun checks; a `nebartva` server authorizes
each call itself from an attestation Ilekun forwards.

Credentials are write-only. The UI and the management tool can set or clear
a named credential, and both show only whether it is set and when it was
last changed. Values are encrypted with AES-256-GCM under a key file in the
data directory, with the server ID and credential name as associated data.
The URL is not a secret: holders of the `ilekun.read` management grant see
it in full, query string included, so an upstream secret belongs in a
credential header, never in the URL.

`nebartva` kind servers are HTTP only and carry no credentials: their
authority is the caller's attestation.

## 3. Assignment and visibility

An assignment is `(principal, server)`. A principal's **catalog** is the set
of enabled servers assigned to it, plus the built-in servers it qualifies for
(Section 7). Visibility follows assignment, never grants: an assigned
principal sees every tool, prompt, resource and skill of the server,
including ones it can't yet call.

Assignments are changed in the UI or through the management MCP. Every change
takes effect on the principal's next request and triggers list change
notifications (Section 4.5).

Assignments may name a Nebartva agent that has never called Ilekun. Ilekun
keeps no agent list of its own: it reads the agents Nebartva registers, and
the UI offers those and every token principal.

### 3.1 Profiles

Sessions started by automation (scheduled jobs, webhook-triggered runs)
often use the same Nebartva identity as the agent's interactive sessions, so
they can't be told apart by principal. A **profile** is a named catalog of
one principal, selected by URL:

| Path               | Catalog                                |
| ------------------ | -------------------------------------- |
| `/mcp`             | The principal's main catalog.          |
| `/mcp/p/<profile>` | The profile's, keyed `<id>@<profile>`. |

The operator defines a profile for a principal (an agent Nebartva lists,
enabled or not, or an existing token principal) with a name matching
`^[a-z0-9][a-z0-9-]{0,31}$` and a note. Profiles work the same way for both
kinds of principal. A profile has its own assignments, keyed by the catalog
key `<id>@<profile>`, and inherits none of the principal's; the management
server needs an assignment to the profile like any server, while the
`nebartva` grant tools are in every catalog (Section 7.2). Neither agent IDs
nor token principal IDs contain `@`, so the key is unambiguous.

The caller authenticates on a profile's path exactly as on `/mcp`: an agent
signs the exact path it called, and Ilekun binds the observed request target
(`/mcp/p/<profile>`) when it asks Nebartva, so an attestation over `/mcp`
doesn't open a profile and the reverse. The path must be sent unescaped.
Only after authentication does Ilekun look the profile up for that
principal; one that isn't defined is HTTP 404 with a JSON-RPC error
(`-32600`, data `{profile, principal}`) and no catalog is used. A malformed
path under `/mcp/p/` is 404 with a JSON-RPC error before authentication.

The profile selects the catalog, never the identity. Grant checks, relayed
and issuer-signed attestations toward upstreams, and upstream connections
are the principal's, the same on every path. The one exception is a server
installed with `isolation: per_profile` (Section 5): its upstream
connection, the URL Ilekun dials and the request target inside the
attestation carry the profile too, so the upstream can tell a principal's
profiles apart. The caller is still the same principal, and everything in
the list below still keys on the catalog key. What is keyed by profile:

- assignments and the catalog built from them;
- legacy sessions, which store the profile and answer only on their path
  (HTTP 403 on another, Section 4.2);
- list-change fan-out: an assignment change of `<id>@<profile>` notifies
  only that profile's session and listen streams; a server change notifies
  every catalog, main or profile, that has the server (Section 4.5);
- task IDs, sealed `requestState` and held calls, which belong to the
  catalog key they were created on;
- activity rows, which record the profile next to the principal.

Removing a profile removes its assignments and sessions and ends its open
streams. Disabling a token principal, or revoking its token, ends its
streams on every path.

## 4. MCP surface

Ilekun serves one MCP endpoint, `/mcp` (and the same endpoint per profile
at `/mcp/p/<profile>`, Section 3.1), and implements the protocol as a
server toward clients and as a client toward upstreams. It targets the latest
revision, 2026-07-28, with the Tasks and Skills extensions, and keeps serving
the older revisions its clients use: Codex negotiates 2025-06-18, Claude Code
2025-11-25 or 2026-07-28, and many agent runtimes 2025-11-25. The spec allows
one endpoint to serve both eras ("dual-era server").

Ilekun owns its JSON-RPC routing. It works on raw messages
(`json.RawMessage`) with a small typed overlay for the fields it reads or
rewrites, so unknown fields, `_meta` keys and extension methods pass through
untouched. The Go SDK's high-level `Server` and `Client` are not used: they
can't serve both eras on one handler, can't express Tasks results or
`notifications/tasks`, and drop unknown fields. The SDK's `jsonrpc` package
and protocol structs may be used for encoding and validation.

### 4.1 Eras

A request is **modern** when its `MCP-Protocol-Version` header is
`2026-07-28` (or a later version Ilekun supports). It is **legacy** when it is
an `initialize` request, carries an `Mcp-Session-Id`, or is a `GET` or
`DELETE`. A modern request carrying `Mcp-Session-Id` is rejected.

Modern requests:

- carry `_meta["io.modelcontextprotocol/protocolVersion"]` (must equal the
  header, otherwise 400 with `-32020`), `clientCapabilities` (required), and
  optionally `clientInfo` and `logLevel`. A missing required key is 400 with
  `-32602`. An unsupported version is 400 with `-32022` and
  `data: {supported, requested}`;
- carry `Mcp-Method`, and for `tools/call`, `prompts/get` and
  `resources/read` also `Mcp-Name` (tool name, prompt name or URI), and for
  `tasks/*` the task ID. Values may use the `=?base64?…?=` sentinel
  encoding. Ilekun checks the headers against the body and answers a
  mismatch with 400 and `-32020`;
- get results with `resultType` and
  `_meta["io.modelcontextprotocol/serverInfo"]`. Results of
  `server/discover`, the list methods and `resources/read` carry `ttlMs`
  and `cacheScope`;
- may be answered with an unknown method as 404 and `-32601`.

Legacy requests follow 2025-11-25: `initialize` negotiates the version.
Ilekun accepts 2025-11-25, 2025-06-18 and 2025-03-26 and answers with the
client's version when supported, otherwise 2025-11-25.

### 4.2 Legacy sessions

`initialize` creates a session: `Mcp-Session-Id` is 32 random bytes in
base64url. The session row stores the principal, negotiated version, client
info, client capabilities (including `capabilities.extensions`) and log
level. It is durable in SQLite, so a restart keeps it valid; some clients
don't re-initialize after a 404, so sessions must outlive Ilekun restarts.

Every request on a session must authenticate as the session's principal,
on the path that created the session (`/mcp` or a profile's, Section 3.1);
a mismatch is HTTP 403. Sessions end on `DELETE`, on revocation of the token
they were created with, or after 30 days idle.

`GET /mcp` opens the session's notification stream (SSE). One stream per
session; a new one replaces the old. Server-to-client requests that belong to
a call (elicitation) go on that call's POST response stream, which is why
Ilekun answers a legacy call with SSE when the call may need input.

### 4.3 Ilekun's capabilities

Ilekun advertises, in `initialize` and `server/discover`: `tools`, `prompts`
and `resources` with `listChanged`, `resources.subscribe` (legacy) and
resource subscriptions (modern), `completions`, `logging`, and the
extensions `io.modelcontextprotocol/skills` (with `directoryRead: true`) and
`io.modelcontextprotocol/tasks`. It forwards a feature to an upstream only
when the upstream advertises it.

Client capabilities flow to upstreams per request:

- to a modern upstream, Ilekun sends the client's own
  `clientCapabilities` (a legacy client's are taken from its session);
- to a legacy upstream, Ilekun's connection was initialized with Ilekun's
  full capabilities, so Ilekun itself handles any mismatch: it declines
  elicitation the client can't do (Section 4.9) and, when the upstream
  returns a task to a client without the Tasks extension, polls the task
  itself and returns the final result.

Ilekun never returns a task to a client that didn't declare the Tasks
extension, and never asks a client for a feature it didn't declare
(`-32021` where the spec requires it).

### 4.4 Names

Every upstream name is namespaced by alias:

| Upstream item                | Exposed as                     |
| ---------------------------- | ------------------------------ |
| tool `search`                | `<alias>__search`              |
| prompt `review`              | `<alias>__review`              |
| resource `x://a/b`           | `<alias>+x://a/b`              |
| template `x://{id}`          | `<alias>+x://{id}`             |
| skill `skill://p/s/SKILL.md` | `skill://<alias>/p/s/SKILL.md` |

Aliases contain no `_`, `+` or `/`, so every exposed name maps back to one
server. For skills, `uri` and every `resources[].uri` are rewritten
consistently. The final segment is unchanged, so skill names stay the same,
and digests still match because the bytes don't change. A skill under a
non-`skill` scheme is exposed with the resource rule.

An exposed tool or prompt name longer than 128 characters is shortened to
its first 115 characters plus `_` and 12 hex characters of its SHA-256, and
Ilekun keeps the mapping.

Ilekun rewrites names in requests and results: lists, `resources/updated`
notifications, embedded resources and resource links in results, completion
references, `Mcp-Name` headers, and skill listings. It doesn't rewrite free
text. Unrecognized `Mcp-Param-*` headers are forwarded unchanged, as the
spec requires.

### 4.5 List changes

A principal's lists change when:

- an assignment is added or removed;
- a server is enabled, disabled, edited or removed;
- an upstream sends `notifications/tools/list_changed`,
  `notifications/prompts/list_changed` or
  `notifications/resources/list_changed`;
- a periodic relist finds a different list (an upstream redeployed without
  notifying). The relist interval is the upstream's `ttlMs` when it gives
  one, bounded to 30 seconds to 10 minutes, otherwise 2 minutes.

For each affected catalog (a principal's main catalog or one of its
profiles, Section 3.1), Ilekun sends the matching `list_changed`
notification on every open legacy session stream of that catalog that
declared nothing contrary, and on every `subscriptions/listen` stream of that
catalog that subscribed to it. An assignment change reaches only the catalog
whose assignments changed; a server change reaches every catalog that has
the server, or every stream when the server was disabled or removed. The
Skills extension defines no change notification; a skills change is sent
as `resources/list_changed`, since skills are resources. Clients that
ignore notifications see the change after reconnecting. A legacy session
created before Ilekun last started is sent all three `list_changed`
notifications on its first stream after the start, since a new release can
change every catalog.

### 4.6 Listen streams

A modern client's listen request names `toolsListChanged`,
`promptsListChanged`, `resourcesListChanged`, `resourceSubscriptions`
(exposed URIs) and, with the Tasks extension, `taskIds` (Ilekun task IDs).
Ilekun answers on an SSE stream whose first message is
`notifications/subscriptions/acknowledged` with the honored subset, and tags
every message with `_meta["io.modelcontextprotocol/subscriptionId"]` equal
to the listen request's id. Several concurrent listens are allowed. Ilekun
ends a stream gracefully with a `{resultType: "complete"}` response when the
principal is disabled or its token revoked.

Legacy clients use `resources/subscribe` and `resources/unsubscribe` on their
session instead. Toward upstreams, Ilekun subscribes with whichever mechanism
the upstream's era has, once per (server, connection), and fans updates out
to every subscriber.

### 4.7 Upstream eras

For `generation: auto`, Ilekun first sends `server/discover` as a modern
request. A modern result makes the upstream modern. A 4xx without a
recognizable modern error body, or a JSON-RPC method-not-found, makes it
legacy, and Ilekun opens a legacy session with `initialize` (2025-11-25).
stdio upstreams are probed the same way, with a 5 second timeout also
meaning legacy. The result is cached per server and redone after a
connection failure.

### 4.8 Method routing

| Method                                                       | Handling                                               |
| ------------------------------------------------------------ | ------------------------------------------------------ |
| `initialize`, `server/discover`                              | Ilekun answers itself.                                 |
| `ping`                                                       | Legacy only; Ilekun answers.                           |
| `tools/list`, `prompts/list`                                 | Merged across the catalog, namespaced.                 |
| `resources/list`, `resources/templates/list`                 | Merged, namespaced.                                    |
| `skills/list`                                                | Merged across servers declaring the Skills extension.  |
| `tools/call`, `prompts/get`                                  | Routed by prefix, authorized by kind (Section 6).      |
| `resources/read`, `resources/directory/read`, `skills/get`   | Routed by URI.                                         |
| `resources/subscribe`, `resources/unsubscribe`               | Legacy only. Routed by URI; Ilekun tracks subscribers. |
| `subscriptions/listen`                                       | Modern only. Ilekun's own stream (Section 4.6).        |
| `completion/complete`                                        | Routed by the prompt name or template URI in `ref`.    |
| `logging/setLevel`                                           | Legacy only. Stored on the session.                    |
| `tasks/get`, `tasks/update`, `tasks/cancel`                  | Routed by Ilekun task ID (Section 4.9).                |
| `notifications/cancelled`, `notifications/progress`          | Mapped to the upstream request or progress token.      |
| Unknown method                                               | Method not found.                                      |

Merged lists are returned in one page sorted by exposed name, which gives the
deterministic order 2026-07-28 asks for. Their `cacheScope` is `private`,
because a catalog depends on the principal, and their `ttlMs` is the
smallest upstream TTL, capped at 60 seconds. Ilekun pages through each
upstream up to 64 pages. A list request reaches only the servers in the
caller's catalog, in parallel, each with a 10 second timeout. A server that
fails is left out of that answer and reported in the UI; it is not an error
for the client.

Log messages: modern clients get upstream `notifications/message` only when
their request carried a `logLevel`, and at or above it. Legacy clients get
them at or above the session's level.

### 4.9 Tasks and requests for input

**Tasks.** When an upstream answers a `tools/call` with `resultType: "task"`,
Ilekun stores `(ilekun task ID, principal, server, upstream task ID)` and
returns the task with its own ID, 128 random bits in base64url. `tasks/get`,
`tasks/update` and `tasks/cancel` look the ID up and require the same
principal; any other caller gets `-32602`, as for an unknown task. Task IDs
inside results and `notifications/tasks` are rewritten. Rows are kept until
the task's TTL plus one hour, or 7 days without a TTL. Cancellation of a task
uses `tasks/cancel`, never `notifications/cancelled`.

**Input requests.** Only elicitation crosses eras. Sampling and roots,
deprecated in 2026-07-28, are forwarded only between legacy peers that both
declared them; otherwise Ilekun answers the upstream with an error.

| Client | Upstream | What Ilekun does                                                                                                                                                                     |
| ------ | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| legacy | legacy   | Forwards `elicitation/create` on the call's response stream and maps ids.                                                                                                            |
| modern | modern   | Passes `input_required` through, wrapping the upstream's `requestState` in Ilekun's own (below).                                                                                     |
| modern | legacy   | Holds the upstream call open, answers the client `input_required` with the upstream's elicitation, and replies to the upstream when the client retries, or declines after 5 minutes. |
| legacy | modern   | Turns each `inputRequests` entry into `elicitation/create` to the client, then resends the call upstream with `inputResponses` and the upstream's `requestState`.                    |

Ilekun's `requestState` is sealed (AES-256-GCM under a key derived from
`credentials.key`) over the server alias, principal, upstream
`requestState` or held-call ID, and an expiry. A retry whose state doesn't
open, or names another principal, is rejected with `-32602`.

### 4.10 Limits

Request bodies are capped at 16 MiB and upstream responses at 100 MiB.
Upstream calls time out after the client's own cancellation or 10 minutes,
whichever is first. Task-augmented calls are not limited by that timeout.

## 5. Upstream connections

- **HTTP, credentialed** (`open` and `granted`): one connection per server,
  or per principal when `isolation: per_principal`. Credentials are added as
  configured headers.
- **HTTP, `nebartva` kind**: one connection per (server, principal), because
  the upstream authorizes per principal. Each request carries a fresh
  Ilekun-signed attestation (Section 6.3).
- **HTTP, `nebartva` kind with `isolation: per_profile`**: one connection per
  (server, principal, profile), dialing `<url>/p/<profile>` for a session on
  that profile's path and `<url>` on `/mcp`. The profile is part of the
  signed request target, so the upstream sees which profile a call was made
  on and the agent cannot present another one. Use it when the upstream
  serves each profile its own tools: `per_principal` already keeps
  principals apart, but not one principal's profiles.
- **stdio**: one supervised child per server, or per principal. Ilekun starts
  it on first use, restarts it with exponential backoff (1 s up to 60 s), and
  stops it after 30 minutes without use. Credentials go into its environment.
  It runs in its own working directory under the data directory. stderr is
  kept as a bounded log (64 KiB per server) shown in the UI. A stdio child
  runs as Ilekun's own user and can read Ilekun's keys; see
  [stdio-isolation.md](stdio-isolation.md).

Ilekun's upstream HTTP client does not follow redirects, so stored credential
headers are never re-sent to another URL; a redirect reaches the caller as an
upstream error. Errors returned to callers name the server alias and a
generic reason, not the upstream URL.

Legacy upstream connections keep their own `Mcp-Session-Id` and GET stream
for notifications. Modern upstreams get a `subscriptions/listen` stream for
list changes, resource updates and task notifications. Lost streams reconnect
with backoff, and every reconnect triggers a relist.

### 5.1 Health

Ilekun checks every enabled server when it starts, when the server is
added or changed, on demand from the UI, and then every 5 minutes while the
server has no live connection. A live connection counts as healthy without
extra traffic, since it is relisted anyway. A stdio server that passed is
checked only hourly, because a check may start the child; one stopped for
idleness stays healthy. At most four checks run at once, and concurrent
checks of one server share one.

- **`open`, `granted`, stdio**: connect and list the tools, with the
  stored credentials. `healthy` on success, otherwise `down` with the error.
- **`nebartva`**: Ilekun lists the tools as `ilekun.gateway` (Section
  1.4), with an attestation addressed to the server's service ID. Success
  is `healthy` with the tool count, and the listing becomes the server's
  listing. HTTP 403, or a JSON-RPC error about a grant or permission, is
  `needs_grant` ("needs grant" in the UI) with the server's reason: it
  verified the identity but lists only with a grant, which it shouldn't. A
  network error, 5xx or other failure is `down`. Once the server answered
  the identity, it is listed again every 30 minutes, as well as on demand
  and when it is added or changed.
- **`nebartva`, fallback**: when Nebartva isn't configured, or the server
  refuses the identity itself (HTTP 401, for example because the operator
  disabled `ilekun.gateway` or Ilekun's signer may not address the
  service), Ilekun sends an unauthenticated `server/discover`, without
  following redirects. 401, 403 and other 4xx (except 404 and 410) or 2xx
  mean `reachable` (with the refusal noted); a network error, 5xx, 3xx, 404
  or 410 means `down`. A live connection on behalf of a principal makes a
  `reachable` or `down` server `healthy`.

Before the first check a server is `checking`; a disabled one isn't checked.

A check whose outcome changes is logged. A check that fails or is refused,
meaning one that records an error (`down`, `needs_grant`, or `reachable`
because the server refused `ilekun.gateway`), logs the warning
`server check failed` with the alias, kind, state, detail and error. It
does this when the previous check passed, or failed in another state, or
when it is the server's first check since Ilekun started. The first check
that passes after a failure logs `server check passed again` at info. This
holds across a definition change, so the fix of a broken server is logged.
Repeated outcomes log nothing, so a server that stays broken logs once, not
every 5 minutes.

The last successful tool listing of each server, for whichever principal it
was made (or for Ilekun itself), is kept with its time in the
`tool_listings` table, so a Nebartva-kind server's tools stay visible after
a restart. While the last check listed a Nebartva-kind server as
`ilekun.gateway`, that listing stays and principals' listings don't replace
it; otherwise the newest principal's listing is kept, with whom it was for.

Each tool is validated as it is taken from an upstream, and a tool whose
definition is not valid MCP is left out of the listing rather than served.
A strict client validates the whole aggregated `tools/list` as one
document, so one invalid definition would hide every tool of every server.
A `null` in an optional key is dropped, which says the same thing as its
absence; nothing else is repaired. The server stays `healthy` and names the
excluded tools in its health as a warning, logged once per change.

## 6. Authorization

Authorization is assignment, then the server kind's rule.

### 6.1 Open servers

Assignment is access.

### 6.2 Granted servers

Ilekun is the resource service toward Nebartva, service ID `ilekun`. A
`tools/call`, `prompts/get`, `resources/read`, `resources/directory/read`,
`skills/get` or `completion/complete` needs the capability:

```json
{
  "type": "ilekun.server",
  "payload": { "server": "<alias>", "access": "read" }
}
```

For a tool, `access` is the grant the server's **grant policy** says the
tool needs. By default, a tool needs `read` when its
`annotations.readOnlyHint` is true and `write` otherwise. The operator (in
the UI, or `update_server`'s `tool_grants`) can change that per server:

- define **named grants** of the server's own besides `read` and `write`
  (`^[a-z][a-z0-9_-]{0,31}$`, at most 32, each with a description shown to
  the approver), asked for as `"access": "<name>"`;
- assign any tool `read`, `write`, a named grant or `closed`;
- choose what every unassigned tool needs: by its hint (the default),
  `closed`, or one catch-all grant.

Grants don't overlap: each covers only the tools that need exactly it, so a
`write` grant does not cover a `read` tool, and neither covers a tool
assigned a named grant. A `closed` tool is callable by nobody and left out
of tool lists; a call to it is refused as an unknown tool, without asking
Nebartva. Because the capability is computed before the caller is
authenticated, Ilekun rechecks once the tool name resolves and refuses the
call unless the authorized access is exactly the grant that tool needs.

Prompts, resources, skills and completions are `read`. A task on a granted
server is checked on every request against the stored task's server:
`tasks/get` needs `read`, `tasks/update` and `tasks/cancel` need `write`,
so a revoked grant stops driving a task. Listing needs no grant.

For a Nebartva agent, Ilekun asks `POST /v1/request-authorize` with the
inbound attestation and the capability. For a token principal, Ilekun signs
an attestation of the inbound request for its own audience, using its signer
key and an issuer-signed assertion, and asks the same endpoint. Both asks go
through Nebartva's Go resource package (`nebartvaresource`), by session
(agent grants also cover them), with `include_principal`; the caller's
identity is only the principal in the answer. A denial returns a tool error
naming the capability and how to request it: with the built-in
`nebartva__request_grant` tool and service `ilekun` (Section 7.2). Ilekun's
registration lets it ask for the verified principal on denials too, so a
denied caller is still identified for its profile, session and assignments.

Ilekun's validation callback, `POST /.well-known/nebartva/validate`,
accepts exactly these capability types: `ilekun.server` (on a `granted`
server, with `read`, `write` or one of that server's named grants),
`ilekun.mcp.access` (Section 7.3), and the management types of
Section 7.1 (`ilekun.read`, `ilekun.server.install`,
`ilekun.server.manage`, `ilekun.profile.assign`, `ilekun.profile.create`,
`ilekun.profile.manage`). It checks that each named server or identity can
be the target of that type, and returns display text for the approver. It
offers agent and session scope for agents, and agent scope for `ilekun.`
principals.

### 6.3 Nebartva-aware servers

The upstream authorizes. Ilekun forwards each request with a fresh
attestation of the rewritten request:

- for a Nebartva agent, a relayed attestation nesting the agent's inbound
  one;
- for a token principal, a v1 request attestation signed by Ilekun's signer
  key, nesting an issuer-signed local assertion;
- for `ilekun.gateway`, the same as for a token principal, for discovery
  only (Section 1.4).

The attestation's audience is the upstream's Nebartva service ID. Tool calls
carry an `Idempotency-Key`, the client's when it sent one, otherwise a new
one, and the key is part of the binding.

For a server with `isolation: per_profile` the request target is the
profile's, `<url>/p/<profile>`, so the binding covers which of the
principal's profiles the call was made on (Section 5). Ilekun takes the
profile from the path the caller addressed, never from anything the caller
claims in the attestation, which is what makes the profile unforgeable.

## 7. Built-in servers

Built-in servers appear in catalogs like installed ones: `ilekun`
(management) and `access` (temporary access), which are assigned, and
`nebartva` (grant tools), which every catalog has when Nebartva is
configured.

### 7.1 Management server

Assignable like any server. Every tool needs a Nebartva grant on service
`ilekun`:

| Tool               | Effect                                                                         | Grant                   | Payload Ilekun asks with             |
| ------------------ | ------------------------------------------------------------------------------ | ----------------------- | ------------------------------------ |
| `list_servers`     | Servers with kind, transport, health and which credentials are set.            | `ilekun.read`           | `{"resource":"ilekun"}`              |
| `get_server`       | One server's definition, credential status, health and tools.                  | `ilekun.read`           | `{"resource":"ilekun"}`              |
| `check_server`     | Check one server now, like "Check now" in the UI.                              | `ilekun.read`           | `{"resource":"ilekun"}`              |
| `list_principals`  | Token principals, Nebartva's agents and profiles.                              | `ilekun.read`           | `{"resource":"ilekun"}`              |
| `list_assignments` | Assignments, optionally for one principal or profile.                          | `ilekun.read`           | `{"resource":"ilekun"}`              |
| `install_server`   | Install an HTTP server, optionally with its credential values.                 | `ilekun.server.install` | `{"servers":[{"server":S,"url":U}]}` |
| `update_server`    | Change a server: HTTP definition, `enabled`, `credentials` (set or clear).     | `ilekun.server.manage`  | `{"servers":[S]}`                    |
| `remove_server`    | Remove a server with its credentials and assignments.                          | `ilekun.server.manage`  | `{"servers":[S]}`                    |
| `assign_server`    | Assign a server to an identity.                                                | `ilekun.profile.assign` | `{"identities":[I],"servers":[S]}`   |
| `unassign_server`  | Remove an assignment.                                                          | `ilekun.profile.assign` | `{"identities":[I],"servers":[S]}`   |
| `create_principal` | Create a token principal; returns its token once.                              | `ilekun.profile.create` | `{"identities":[I]}`                 |
| `create_profile`   | Create a profile `<id>@<profile>` of an agent or token principal.              | `ilekun.profile.create` | `{"identities":[I]}`                 |
| `rotate_token`     | Replace a token principal's token, revoking the old one; returns the new once. | `ilekun.profile.manage` | `{"identities":[I]}`                 |
| `delete_profile`   | Delete a profile with its assignments.                                         | `ilekun.profile.manage` | `{"identities":[I]}`                 |
| `delete_principal` | Delete a token principal or agent with its profiles and assignments.           | `ilekun.profile.manage` | `{"identities":[I]}`                 |

`S` is a server alias, `U` the URL as stored (trimmed), and `I` an identity:
an agent ID, a token principal ID (`ilekun.<name>`) or a profile
(`<id>@<profile>`). Ilekun always names one target per list and asks with
`allow_target_subset`, so Nebartva also accepts a grant whose lists contain
that target among others: one grant for `{"servers":["docs","wiki"]}` covers
`update_server` and `remove_server` on either, and one for
`{"identities":["atlas"],"servers":["docs","wiki"]}` covers every pairing.
This needs a Nebartva that supports `allow_target_subset`.

No tool returns a credential value; `get_server` shows which credentials are
declared, where they are sent and whether each is set, and a stdio server's
environment variable names only. `create_principal` and `rotate_token`
return a bearer token once, in that call's result, as the UI's token page
does; it is never stored, logged or shown again.

`install_server` and `update_server` take the server form's HTTP fields
(`server` for the alias, `display_name`, `description`, `kind`, `url`,
`credential_headers`, `nebartva_service`, `generation`, `isolation`), plus
`enabled`, `allow_temporary_access` and `credentials`, and validate them as
the UI does. `update_server` also takes `tool_grants`, a granted server's
whole grant policy (Section 6.2), which replaces the stored one; it needs
both `grants` and `tools`, empty to clear them, and `get_server` shows the
policy and the grant each tool needs. `install_server` sets its
`credentials` (values by declared name) in the same transaction as the
server. `update_server` changes only
what it is given and applies it in one transaction with one change event:
the definition, then `enabled`, then `credentials` (a value sets, `null`
clears). When the definition moves the URL to another origin (scheme, host
or port), every stored credential is deleted first, and the result names the
ones the call didn't set again: otherwise a manage grant could send them to
another host. Credentials set in the same call are stored for the new
origin. The UI's own edits keep credentials. Top-level argument keys must
match the schema exactly, so a differently cased key can't name another
target than the grant check read.

The tools never install or reconfigure a stdio server: one runs inside
Ilekun's container as Ilekun's user and could read its keys
([stdio-isolation.md](stdio-isolation.md)). On a stdio server,
`update_server` changes only `description`, `allow_temporary_access`,
`enabled`, `credentials` and `tool_grants`, and `remove_server` removes one. The
built-ins can't be installed, changed or removed. Calls refused from their
arguments alone (a built-in alias, `transport: stdio`, assigning
`nebartva`, an identity of the wrong kind for the tool) ask for no grant;
malformed arguments always need one.

Ilekun's validation callback (Section 6.2) checks every list: 1 to 16
targets, none repeated. Install targets must be free, valid aliases at URLs
the store accepts (at most 512 bytes); manage targets must be installed
servers; assign targets must be installed servers or `ilekun`, never
`nebartva`, and identities that exist (any well-formed agent ID counts).
Create targets must not exist yet (a profile's token principal must);
profile.manage targets must exist (an agent ID also when only its profiles
or assignments name it). The approver's display names every target; a grant
whose display would not fit Nebartva's limits is refused rather than cut
short. `ilekun.read` may be standing; every other management grant is
limited to 24 hours, never standing. Every change uses the store functions
the UI uses and emits the same change events, so the affected catalogs get
`list_changed` and deleted or rotated identities' sessions end.

### 7.2 Grant tools

When Nebartva is configured, every agent and token principal has it, in its
main catalog and in every profile, without an assignment, and it can't be
assigned or unassigned. Ilekun's discovery identity `ilekun.gateway` never
has it. Ilekun proxies the Nebartva authority MCP (`list_services`,
`request_grant`, `grant_status`, `release_grant`) as stateless JSON-RPC
POSTs to `<nebartva url>/mcp`. Listing needs no identity. A call is
identified according to the caller:

- **Token principal:** Ilekun adds an issuer-signed legacy `Agent-Session`
  token and an approval proof naming the `operator` channel.
- **Agent:** Ilekun sends no `Agent-Session` or `Agent-Approval-Assertion`.
  It sends `Nebartva-Request` with a `nebartva.relayed-attestation.v1`
  whose audience is `nebartva`, the service ID Nebartva reserves for its
  authority, nesting the agent's inbound attestation and binding the exact
  request Ilekun sends (`POST /mcp`, `content-type: application/json`, the
  body). As for every relay, Nebartva must already have consumed the
  inbound attestation for Ilekun, which the call's own authentication does;
  otherwise Nebartva answers `relay_inbound_unconsumed`. The authority takes
  the identity only from this header, and the approval channel from the
  agent's issuer-signed session assertion (`approval_channel` in
  `nebartva.local-session.v1`); Ilekun adds nothing about the channel. A
  headless session has none: `request_grant` then fails with
  `approval_channel_required`, which Ilekun passes on with a note saying
  what it means.

Nebartva must enable `allow_relay: true` on Ilekun's request signer. Relays
and inbound signers have no destination allowlist. The authority's answers
are passed on unchanged otherwise.

### 7.3 Temporary access

The `access` built-in is assigned like any server. It offers
`list_available_servers`, which names and describes the servers the caller
could activate (enabled servers that allow temporary access and are not
already in its catalog), and `activate_server`, which adds one server to
the principal's catalogs for the life of an approved, non-standing
`ilekun.mcp.access` grant with payload `{"server": "<alias>"}`, at most 24
hours. A server with `allow_temporary_access: false` is never offered or
activated. Temporary access only changes visibility: the server's own
authorization (Section 6) still applies to every call.

## 8. Web UI

Server-rendered HTML with a small amount of JavaScript, embedded in the
binary. Every page works without JavaScript. White and neutral gray
surfaces; saturated color only for text, borders and compact pills: server
kinds (`nebartva`, `granted`, `open`), principal kinds (agent, token),
state, health and outcomes each have their own color. Pages:

- **Servers**: a table of every server with its kind, transport, state,
  health (Section 5.1), tool count and last check, sortable by any column
  (header links sort on the server; with JavaScript the rows reorder in
  place). Each server's page shows its health, its tools from the last
  listing, its credentials when it declares any (set or clear, values never
  shown), for `granted` servers the grant policy (named grants, the grant
  each tool needs, and what unassigned tools need), and the definition
  form, which shows only the fields of the chosen kind and transport.
  "Check now" runs a health check at once.
- **Principals**: create a token principal (token shown once), rotate,
  revoke, disable, delete. Nebartva's agents, read from Nebartva and shown
  read-only, with "Remove from Ilekun" for those Ilekun holds state for, and
  agents with Ilekun state that Nebartva no longer lists. Add or remove a
  profile of an agent or token principal, with a note; each profile is
  listed with its MCP URL.
- **Assignments**: a matrix with a row per server (built-ins first) and a
  column per principal, with live toggles. The `nebartva` row comes first
  and is locked: every cell is ticked and none is a toggle. Each profile is
  a column of its own right after its principal's ("atlas @ nightly"); a
  principal's columns form a group. Assign by ID accepts `<id>@<profile>`.
- **Activity**: recent calls (time, principal, server, tool, outcome,
  latency), without arguments or results, with a 24-hour summary and filters
  by principal, server and outcome.
- **Status**: version, the MCP URLs (`/mcp` and `/mcp/p/<profile>`),
  signing key and Nebartva configuration.

## 9. Storage, keys and configuration

SQLite (`modernc.org/sqlite`, WAL) in the data directory holds servers,
encrypted credentials, principals, token hashes, profiles, assignments
(keyed by principal ID or `<id>@<profile>`), legacy sessions (with their
profile), task mappings, activity (with the profile) and the last tool
listing of each server. Activity is pruned after 30 days.

The data directory also holds two generated files, mode 0600, created on
first start when absent:

- `credentials.key`: 32 random bytes for credential encryption;
- `signing.key`: the Ed25519 key Ilekun uses as Nebartva issuer, signer and
  relay. Its public key is shown on the UI's status page and printed at
  startup, for Nebartva's issuer and signer registrations. There is no signer
  destination allowlist for token principals or `ilekun.gateway` discovery.

The YAML config file sets:

```yaml
server:
  bind: 0.0.0.0:8690
  public_origin: https://ilekun.example.test
  data_dir: /var/lib/ilekun
nebartva:
  authority_url: https://nebartva.example.test # authority and service API
  service_id: ilekun
  service_token: <secret>                 # optional; without it, granted
                                          # servers deny and relays fail
  validation_token: <secret>              # optional, with service_token
  issuer_id: ilekun
  signer_id: ilekun
  relay_id: ilekun
  agent_id_prefix: ilekun.
browser:
  host: ilekun.example.test
  issuer: https://id.example.test
  trusted_proxy_ips: [192.0.2.10]
  allowed_groups: [operators]
```

Without a `nebartva` section Ilekun runs bearer-only: token principals use
the `open` servers they are assigned. Agent attestations are rejected, and
everything that needs a grant decision or an attestation fails closed:
`granted` and `nebartva` servers, the management tools and temporary
access. The `nebartva` grant tools are not offered.

## 10. HTTP routes

| Route                                    | Who                   | Purpose                                   |
| ---------------------------------------- | --------------------- | ----------------------------------------- |
| `POST /mcp`                              | agents, token clients | MCP requests.                             |
| `GET /mcp`                               | agents, token clients | Legacy session stream.                    |
| `DELETE /mcp`                            | agents, token clients | End a legacy session.                     |
| `/mcp/p/<profile>`                       | agents, token clients | All of the above, per profile.            |
| `POST /.well-known/nebartva/validate`    | Nebartva              | Capability validation callback.           |
| `POST /.well-known/nebartva/revocations` | Nebartva              | Grant revocation push; acknowledged only. |
| `GET /healthz`                           | anyone                | `{"status":"ok"}` only.                   |
| `GET /.well-known/openapi.json`          | anyone                | OpenAPI document for every route.         |
| everything else                          | operator via gateway  | UI and `/api/`.                           |

## 11. Packaging

- One container image with the `ilekun` binary, Node.js with `npx`, and
  Python with `uv`/`uvx`, so common stdio servers run. It runs as any
  uid:gid with a read-only root, `HOME` and caches on writable mounts.
- Calendar version `YYYY.MM.DD` in `VERSION`, with a same-day suffix.

## 12. Testing

- Unit tests per package.
- Protocol tests drive Ilekun with Go SDK clients of each generation
  (2025-06-18, 2025-11-25, 2026-07-28) against fixture upstreams of each
  generation, over HTTP and stdio, covering every method in Section 4.8,
  namespacing, list changes, tasks, skills, elicitation translation, and
  session durability across a restart.
- An end-to-end environment (`e2e/`) runs a real Nebartva, a Nebartva-aware
  fixture service as a `nebartva` upstream, Ilekun, and fixture servers, and
  checks attested agents, token principals, relayed and issuer-signed
  attestations, operator-channel approvals, `granted` denials and allows,
  and the management tools, including installing, changing and removing a
  server over MCP.

## 13. Not in this version

- Session resumability (`Last-Event-ID`) on legacy streams.
- OAuth to upstreams; upstream credentials are static secrets.
- Isolating stdio servers from Ilekun's keys
  ([stdio-isolation.md](stdio-isolation.md)).
