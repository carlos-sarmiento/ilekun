# internal/nebartva

Ilekun's connection to the Nebartva grant authority. Request checks, grant status reads and both callbacks use the
shared resource package `github.com/carlos-sarmiento/nebartva/go/nebartvaresource`
(its `nebartva` configuration block is built from `authority_url`, `service_id` and the two
tokens). Ilekun keeps its relay, its own capabilities with
`allow_target_subset`, the directory-driven validation policy, and the
authority MCP client. `mint/` is a verbatim copy of Nebartva's
`pkg/nebartvamint`; mint every token through it.

## Wiring

```go
client, err := nebartva.New(nebartva.Config{...}, signingKey) // *nebartva.Client
auth := nebartva.NewAuthenticator(client, tokenDirectory)    // core.Authenticator
// client is the core.Attester and the core.AuthorityProxy.
grantTools := nebartvaproxy.New(client, nil)                 // core.Builtin "nebartva"
mux.Handle("POST /.well-known/nebartva/validate", client.ValidationHandler(catalog))
mux.Handle("POST /.well-known/nebartva/revocations", client.RevocationHandler())
```

Without `URL` and the tokens, every Nebartva step returns
`core.ErrNebartvaUnavailable` and both callbacks answer 503. The URL must be
HTTPS, and `service_token` and `validation_token` are set together (32 to 4096
visible ASCII characters each). Token principals without a capability still
authenticate.

## Nebartva calls

| Caller                         | Call                                                                      |
| ------------------------------ | ------------------------------------------------------------------------- |
| Agent, no capability           | `request-authenticate`, once                                              |
| Agent, capability              | `request-authorize`, once, scope `session` (agent grants also match)      |
| Token principal, no capability | none                                                                      |
| Token principal, capability    | `request-authorize`, scope `session`, with an attestation Ilekun mints    |
| Token principal, denied read   | a second `request-authorize` for the `write` form (write covers read)     |

Every check sets `include_principal`, and an agent's identity is only the
principal in Nebartva's answer; Ilekun never reads it from the attestation.
Token principals' grants are agent scoped and cover the session ask.
An agent request fails as `core.ErrUnauthenticated` when Nebartva does not
authenticate the attestation or denies it as `request_attestation_invalid`,
`request_binding_mismatch`, `replay_conflict` or `replay_detected`, and when
the verified principal is under Ilekun's own prefix, on the `ilekun` runtime,
or relayed by another relay. A Nebartva **service identity** (an agent ID
beginning `service.`) is also `core.ErrUnauthenticated` on an MCP path, as
`service_identity_http_only`: MCP is for agents, and a service calls the HTTP
API. Both MCP paths are covered, `/mcp` and every `/mcp/p/<profile>`, because
the agent check goes through the package's `Verify` with the request's own
path named in its discovery options; the plain `Authorize` and `Authenticate`
calls only ever compare against the default `/mcp`.

The package refuses a service identity only on an allow, so a grant denial
carries no such check: it comes back with the caller's verified principal and
nothing marking what kind of caller it is. `agent` therefore turns a verified
`service.` principal on that path away as `core.ErrServiceIdentityHTTPOnly`
before it can be accepted as an agent, so it never reaches profile, session or
server handling. HTTP answers it with 403 and no `WWW-Authenticate` challenge:
the caller is unauthenticated for MCP, and no credential it could send next
would change that.

A retried answer (`retry: true`) means the
attestation was already used; the resource package answers it as
`replay_detected`, which is also `core.ErrUnauthenticated`. A malformed answer
is `core.ErrNebartvaUnavailable`. An agent's ask also sets
`include_principal_on_denial` (the package's `WithPrincipalOnDenial`), which
Nebartva honours only because Ilekun's registration sets
`expose_principal_on_denial`; without it every agent ask fails with
`principal_on_denial_not_permitted` (`core.ErrNebartvaUnavailable`). Any other
denial carries the verified principal, so the agent stays identified for its
profile, session, visible servers and audit, and its attestation may be
relayed like an allowed one. A denial without a principal is
`core.ErrUnauthenticated`. A token principal whose capability
cannot be checked gets its `Inbound`, a denying `Decision` and
`core.ErrNebartvaUnavailable`.

`AttestUpstream` relays only an inbound attestation that this client's
Authenticator had Nebartva verify (for at most 60 seconds),
and only before the attestation itself expires; otherwise it returns
`ErrInboundUnverified` or `ErrInboundExpired`. Nebartva also requires
the agent's signer registration to list the upstream service.

`AuthorityAttestation` is the same relay with the audience `nebartva`, the
service ID Nebartva reserves for its authority MCP: the built-in `nebartva`
server sends it in `Nebartva-Request` for an agent's grant-tool call
. `AuthorityHeaders` signs `Agent-Session` and
`Agent-Approval-Assertion` for token principals only.

## Validation callback

`POST /.well-known/nebartva/validate`, called by Nebartva with
`Authorization: Bearer <validation_token>`.

| Outcome                                   | Answer                                         |
| ----------------------------------------- | ---------------------------------------------- |
| Method other than `POST`                  | 405                                            |
| Wrong or missing token                    | 401                                            |
| No callback token configured              | 503                                            |
| Body over 64 KiB                          | 413                                            |
| Body not strict JSON of Nebartva's form   | 200, `valid: false`, `request_invalid`         |
| Catalog error                             | 503                                            |
| `ilekun.gateway` asks for a grant         | 200, `valid: false`, `request_invalid`         |
| Unknown type, bad payload or server       | 200, `valid: false`, `capability_invalid`      |
| `ilekun.` principal asks session scope    | 200, `valid: false`, `scope_unsupported`       |
| Standing change grant (not `ilekun.read`) | 200, `valid: false`, `standing_unsupported`    |
| Change grant over 24 hours                | 200, `valid: false`, `ttl_out_of_range`, 86400 |
| Accepted                                  | 200, `valid: true` with display and options    |

The package checks the token, decodes the request strictly and builds the
answer; the policy decides from the directory.

Accepted capabilities:

| Type                    | Payload                                           | Targets must be                                                                                       |
| ----------------------- | ------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| `ilekun.server`         | `{"server": alias, "access": "read"\|"write"}`    | an installed server of kind `granted`                                                                 |
| `ilekun.read`           | `{"resource": "ilekun"}`                          | none                                                                                                  |
| `ilekun.server.install` | `{"servers": [{"server": alias, "url": url}, …]}` | free, valid aliases (not built-ins) at URLs the store accepts, at most 512 bytes                      |
| `ilekun.server.manage`  | `{"servers": [alias, …]}`                         | installed servers                                                                                     |
| `ilekun.profile.assign` | `{"identities": [id, …], "servers": [alias, …]}`  | existing token principals and profiles, any agent ID; installed servers or `ilekun`, never `nebartva` |
| `ilekun.profile.create` | `{"identities": [id, …]}`                         | identities that don't exist yet; a profile's token principal exists or is in the same list            |
| `ilekun.profile.manage` | `{"identities": [id, …]}`                         | existing token principals and profiles, or agent IDs with profiles or assignments                     |

Payloads are decoded strictly (no other keys). Each list has 1 to 16
targets, none repeated; Ilekun asks with one target per list and
`allow_target_subset`, so one grant can cover calls on any of its targets.
An accepted answer echoes the requested option and offers up to five
alternatives: session and agent scope, 1 or 8 hours, plus standing agent
access for `ilekun.server` and `ilekun.read`. Agent IDs under Ilekun's
prefix are offered agent scope only. The display names every target; a
grant whose display wouldn't fit Nebartva's title and summary limits is
refused. `additional_data` names the server (display name, kind, enabled
state) for `ilekun.server`, the resource for `ilekun.read`, and every server
and identity for the change types.

## Revocation callback

`POST /.well-known/nebartva/revocations`, called by Nebartva with the same
`Authorization: Bearer <validation_token>` and a body of
`{"grant_id", "revoked_at", "reason"}` (at most 16 KiB), served by the
package. `revoked_at` may be an RFC 3339 string, integer Unix seconds (what
Nebartva sends today) or absent; `reason` is optional and unknown fields are
ignored. Ilekun keeps no grant state of its own, since every granted call asks
Nebartva, so a well-formed notice is acknowledged and otherwise ignored.

| Outcome                                    | Answer |
| ------------------------------------------ | ------ |
| Method other than `POST`                   | 405    |
| Wrong or missing token                     | 401    |
| No callback token configured               | 503    |
| Body over 16 KiB                           | 413    |
| No `grant_id`, or bad JSON or `revoked_at` | 400    |
| Accepted                                   | 204    |
