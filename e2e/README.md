# End-to-end tests

The `e2e` package runs the real `ilekun` binary against the real Nebartva
authority and fixture MCP servers, and drives it the way operators, token
clients and Nebartva agents do. Everything runs locally on loopback; nothing
is deployed.

## Prerequisites

- Go, as for the rest of the repository.
- `unshare` (util-linux) with unprivileged user namespaces. Nebartva reads its
  configuration only from `/run/nebartva/config.yaml`, so the test starts it
  in a private user and mount namespace with a tmpfs on `/run`.
- A Nebartva repository, by default a `nebartva` checkout next to this one.

The tests skip, rather than fail, when `unshare` or the Nebartva source is
missing. The temporary-access delivery gate requires a run with zero skips.

## Running

```sh
make e2e
```

or directly:

```sh
nice -n 19 ionice -c 3 go test -p 2 -tags e2e -count=1 -v ./e2e/...
```

| Variable                   | Default                    | Meaning                                                                           |
| -------------------------- | -------------------------- | --------------------------------------------------------------------------------- |
| `ILEKUN_BIN`               | built from this repository | Prebuilt `ilekun` binary to test.                                                 |
| `NEBARTVA_BIN`             | built from source          | Prebuilt `nebartva` binary.                                                       |
| `NEBARTVA_SRC`             | unset                      | Source tree to build `nebartva` from, as it is on disk.                           |
| `NEBARTVA_REPO`            | sibling `../nebartva`      | Repository whose committed `NEBARTVA_REF` is built.                               |
| `NEBARTVA_REF`             | `main`                     | Ref exported with `git archive` when `NEBARTVA_SRC` is unset.                     |
| `NEBARTVA_AUTHORITY_RELAY` | unset                      | `1`: a prebuilt `NEBARTVA_BIN` accepts relayed attestations on its authority MCP. |

Without `NEBARTVA_SRC`, the test builds the committed ref rather than the
checkout's working tree, so uncommitted work there does not leak into a run.
Builds run at `nice -n 19` and `ionice -c 3`.

## What runs

- **Nebartva** with a generated configuration: service `ilekun`, whose
  callback origin reaches Ilekun's `/.well-known/nebartva/validate` through an
  HTTPS front; principal issuer, request signer and relay `ilekun` with
  Ilekun's signing key (the signer authenticates fixture principals); agent
  `fossil` with its request signer `host-signer`; and services `vault` and
  `locker`, the Nebartva-aware fixtures. Ilekun's signer enables
  `allow_relay`, and fossil's session assertion names the `operator` approval
  channel. A plain HTTP front routes `/v1/` and
  `/mcp` like a deployment's reverse proxy does.
- **Ilekun** with a generated configuration on a loopback `public_origin`. The
  test reads its signing key from the startup line on stdout.
- **Fixtures**, written with the official Go SDK:

| Alias    | Kind       | Transport | Notes                                                        |
| -------- | ---------- | --------- | ------------------------------------------------------------ |
| `legacy` | `open`     | HTTP      | 2025-11-25 stateful server.                                  |
| `modern` | `open`     | HTTP      | 2026-07-28 stateless server.                                 |
| `creds`  | `open`     | HTTP      | Answers 401 unless `Authorization` is the stored credential. |
| `stdio`  | `open`     | stdio     | `e2e/cmd/e2e-stdio`; writes its PID for the restart test.    |
| `ledger` | `granted`  | HTTP      | `echo` is read-only, `write_note` is a write.                |
| `vault`  | `nebartva` | HTTP      | Verifies `Nebartva-Request` with Nebartva itself.            |
| `locker` | `nebartva` | HTTP      | Like `vault`, but listing needs a `locker.list` grant (403). |

Every fixture has a read-only `echo` and a write tool; `vault` has `whoami`
and `read_secret`, which needs a `vault.read` grant.

## Scenarios

`TestE2E` runs these in order on one environment:

| Subtest                    | Checks                                                                                                                                                                                                                                                                                                                                                                                                  |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `provision`                | Servers, a credential, token principals and assignments (to agents Nebartva lists), all through the UI.                                                                                                                                                                                                                                                                                                 |
| `gateway_discovery`        | `vault` healthy with tools listed as `ilekun.gateway`; `locker` needs a grant to list; a call under the identity is refused in Ilekun and never sent.                                                                                                                                                                                                                                                   |
| `grant_callback`           | Nebartva validates an `ilekun.server` request through Ilekun's callback; operator approves.                                                                                                                                                                                                                                                                                                             |
| `a_token_principal_eras`   | 2025-11-25, 2025-06-18 and 2026-07-28 clients: catalog, credential injection, list changes.                                                                                                                                                                                                                                                                                                             |
| `b_granted_server`         | Denial names the capability; grant through the `nebartva` tools; read allowed, write denied.                                                                                                                                                                                                                                                                                                            |
| `c_attested_agent`         | Attested agent: list (grant tools included), open and granted calls, relayed attestation to `vault`, replay refused.                                                                                                                                                                                                                                                                                    |
| `c2_profiles`              | `fossil` on `/mcp/p/<profile>` sees only its servers, relays to `vault`; path-bound attestation, sessions and list changes; unknown profile 404.                                                                                                                                                                                                                                                         |
| `c3_agent_grant_tools`     | `fossil` uses the `nebartva__` tools through Ilekun: relayed `list_services`, `request_grant`, operator approval, `grant_status`, then the granted call; a headless session gets `approval_channel_required`. Skipped on a Nebartva without the authority relay.                                                                                                                                         |
| `d_management`             | Reads need `ilekun.read`; one `ilekun.profile.assign` grant listing two servers allows assigning both and not a third; `update_server` sets a credential under `ilekun.server.manage`; values never shown.                                                                                                                                                                                              |
| `d2_server_management`     | One `ilekun.server.install` grant naming two servers with their URLs installs both (another URL is denied); one `ilekun.server.manage` grant listing both sets credentials, moves a URL (a new origin clears the credential unless the call sets it again), turns a server off and on with `list_changed`, and removes both, but changes no third server; stdio and built-ins refused; all on Activity. |
| `d3_identity_management`   | One `ilekun.profile.create` grant creates a token principal (token returned once and working), its profile, and refuses to create an agent; one `ilekun.profile.assign` grant assigns them a server; one `ilekun.profile.manage` grant rotates the token (the old one gets 401), deletes the profile and both principals; tokens never in the log or the UI.                                            |
| `g_stdio_restart`          | A killed stdio child is restarted and the next call works.                                                                                                                                                                                                                                                                                                                                              |
| `e_restart_keeps_sessions` | A legacy session from before an Ilekun restart still works after it.                                                                                                                                                                                                                                                                                                                                    |
| `f_revocation`             | Revoking a token in the UI ends its session and stream.                                                                                                                                                                                                                                                                                                                                                 |
| `h_gateway_disabled`       | Disabling `ilekun.gateway` in Nebartva makes `vault` fall back to reachable; enabling restores it; only discovery was ever sent under it.                                                                                                                                                                                                                                                               |

Scenarios that need `/mcp` skip while it is the pre-engine 503 stub.

## Temporary access integration

`d4_temporary_access` exercises real authority approval, explicit activation,
agent-wide discovery, downstream caller identity and operation grants, and
revocation with zero forwarded calls for the existing agent and token fixture
principals.

These tests create isolated local fixture registrations and profiles. They do
not contact production services or create deployed agent identities.
